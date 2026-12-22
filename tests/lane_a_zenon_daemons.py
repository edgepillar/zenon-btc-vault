"""A private Zenon network of go-zenon-v1's daemons for the Lane A swap harness.

One `znnd` makes a Momentum every ten seconds, as the public network does, and
each party runs another as its own user. The genesis file activates the PTLC
contract, holds the counterparty's ZNN, and fuses QSR for the plasma of both
parties' blocks. Nobody can skip the half day until a lock expires, so a swap
has to pay out.
"""

from contextlib import ExitStack, contextmanager
import json
import secrets
import subprocess
import sys
import time

from regtest import RegtestError, require
from tests.lane_a_operators import Service, free_port, note, wait_until
from tests.regtest_lane_a_adaptor import ZNN

QSR = "zts1qsrxxxxxxxxxxxxxmrhjll"
PILLAR_CONTRACT = "z1qxemdeddedxpyllarxxxxxxxxxxxxxxxsy3fmg"
PLASMA_CONTRACT = "z1qxemdeddedxplasmaxxxxxxxxxxxxxxxxsctrp"
PTLC_CONTRACT = "z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady"
TOKEN_CONTRACT = "z1qxemdeddedxt0kenxxxxxxxxxxxxxxxxh9amk0"
PTLC_SPORK = "e59f1e97f1096a18c2bc8421345b2633b11b839adb153e96dc65034c95f83f8d"
UNIT = 10 ** 8
# What every pillar stakes, and enough fused QSR for the plasma of any three blocks of a wallet.
PILLAR_ZNN, WALLET_QSR = 15_000 * UNIT, 105 * UNIT
# Calls a node, as its operator's user and in that user's network.
ASK = """
import sys, urllib.request
request = urllib.request.Request(sys.argv[1], sys.argv[2].encode(), {"Content-Type": "application/json"})
print(urllib.request.urlopen(request, timeout=15).read().decode())
"""


def genesis(chain_id, pillar, funds):
    """The start of a network whose only pillar has the address `pillar`. `funds` has the ZNN of each party's address.
    A daemon refuses the file unless the accounts hold every token that it declares."""
    # The first Momentum has to be later than this.
    timestamp = int(time.time()) - 10
    fused = {pillar: 5_000 * UNIT, **dict.fromkeys(funds, WALLET_QSR)}
    balances = {
        pillar: {ZNN: UNIT}, PILLAR_CONTRACT: {ZNN: PILLAR_ZNN}, PLASMA_CONTRACT: {QSR: sum(fused.values())},
        **{address: {ZNN: amount} for address, amount in funds.items() if amount}}
    return {
        "ChainIdentifier": chain_id, "ExtraData": "zenon-btc-vault lane A", "GenesisTimestampSec": timestamp,
        "SporkAddress": pillar,
        "SporkConfig": {"Sporks": [{
            "Id": PTLC_SPORK, "Name": "PtlcSpork", "Description": "Active from the start", "Activated": True,
            "EnforcementHeight": 1}]},
        "PillarConfig": {
            "Pillars": [{
                "Name": "lane-a", "BlockProducingAddress": pillar, "RewardWithdrawAddress": pillar,
                "StakeAddress": pillar, "Amount": PILLAR_ZNN, "RegistrationTime": timestamp,
                "GiveDelegateRewardPercentage": 100, "PillarType": 1}],
            "Delegations": [{"Name": "lane-a", "Backer": pillar}]},
        "PlasmaConfig": {"Fusions": [
            {"Owner": pillar, "Id": f"{number:064x}", "Amount": amount, "withdrawHeight": 1,
             "beneficiaryAddress": address} for number, (address, amount) in enumerate(fused.items(), 1)]},
        "SwapConfig": {"Entries": []},
        "TokenConfig": {"Tokens": [
            {"Owner": TOKEN_CONTRACT, "TokenName": symbol, "TokenSymbol": symbol, "TokenDomain": "zenon.network",
             "TotalSupply": sum(held.get(token, 0) for held in balances.values()), "MaxSupply": 10 ** 9 * UNIT,
             "Decimals": 8, "IsMintable": True, "IsBurnable": True, "IsUtility": True, "TokenStandard": token}
            for symbol, token in (("ZNN", ZNN), ("QSR", QSR))]},
        "GenesisBlocks": [{"Address": address, "BalanceList": held} for address, held in balances.items()]}


class Daemon(Service):
    """One `znnd`, with the files and the user of the operator that it belongs to."""

    def __init__(self, name, operator, enter, program, start, *, address="127.0.0.1", seeders=(), **settings):
        self._name, self._enter, port, rpc_port = name, enter, free_port(), free_port()
        self.address, self.url = f"{address}:{port}", f"http://127.0.0.1:{rpc_port}"
        config = operator.write("znnd.json", json.dumps({
            "DataPath": str(operator.home / "znnd"), "Name": f"lane-a-{name}", "LogLevel": "warn",
            "GenesisFile": str(operator.write("genesis.json", json.dumps(start))),
            "RPC": {"EnableWS": False, "HTTPHost": "127.0.0.1", "HTTPPort": rpc_port},
            # The default seeders are those of the public network.
            "Net": {"ListenHost": address, "ListenPort": port, "Seeders": list(seeders), "BootstrapPeers": [],
                    "MinPeers": len(seeders)}, **settings}))
        super().__init__("znnd", operator, enter, [str(program), "--config", str(config)])

    def ask(self, method, *params):
        request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        done = subprocess.run([*self._enter, sys.executable, "-B", "-c", ASK, self.url, request], cwd="/",
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=30)
        answer = json.loads(done.stdout) if done.returncode == 0 else {}
        require("result" in answer, f"The {self._name}'s Zenon node did not answer {method}")
        return answer["result"]

    def wait_for(self, height):
        """Waits until the node answers, and has that many Momentums. The first is in its genesis file."""
        def reached():
            require(self.process.poll() is None, f"The {self._name}'s Zenon node has ended")
            try:
                return self.ask("ledger.getFrontierMomentum")["height"] >= height
            except (RegtestError, subprocess.TimeoutExpired):
                return False
        wait_until(reached, time.monotonic() + 90, 0.5, f"The {self._name}'s Zenon node is not at height {height}")


class ZenonDaemons:
    """The private network, and the parties' wallet program."""

    def __init__(self, wallet, daemon):
        self.wallet, self.daemon = wallet, daemon

    @contextmanager
    def nodes(self, network, operator, host, funds):
        """Starts the network, whose pillar belongs to `operator`, and a node for each party. Yields the URL of each
        node. The parties' accounts have their funds from the start."""
        key, password = operator.home / "pillar.key", secrets.token_hex(16)
        pillar = operator.run(str(self.wallet), "-create", "-keyfile", str(key), "-password-file",
                              str(operator.write("pillar.password", password))).strip()
        start = genesis(network.terms.zenon_chain_id, pillar, {party.account: amount for party, amount in funds})
        self._funds = {party.name: (party.account, amount) for party, amount in funds}
        self._network = Daemon("network", operator, (), self.daemon, start, address=host.runner, Producer={
            "Address": pillar, "Index": 0, "KeyFilePath": str(key), "Password": password})
        with ExitStack() as stack:
            def run(node):
                node.start()
                stack.callback(node.stop)
                node.wait_for(1)
                return node
            run(self._network)
            seeder = f"enode://{self._network.ask('stats.networkInfo')['self']['publicKey']}@{self._network.address}"
            self._parties = {party.name: run(Daemon(
                party.name, party.operator, party.enter, host.daemon if party.enter else self.daemon, start,
                seeders=[seeder])) for party, _ in funds}
            for node in self._parties.values():
                # It can have this one only from the network.
                node.wait_for(2)
            note("ZENON_DAEMONS", peer=seeder, **self._network.ask("stats.processInfo"))
            yield [{"rpc": node.url, "payment": None} for node in self._parties.values()]

    def cut_power(self, party):
        self._parties[party.name].cut_power()

    def skip(self, seconds):
        return False

    def finish(self, outcomes):
        """Checks the ZNN by the node that belongs to neither party: the depositor has it, and the contract nothing."""
        unlock = self._network.ask("ledger.getAccountBlockByHash", outcomes["depositor"]["zenon_unlock"])
        require(unlock["address"] == PTLC_CONTRACT and unlock["confirmationDetail"], "The network lacks the unlock")
        (depositor, _), (counterparty, amount) = self._funds["depositor"], self._funds["counterparty"]
        for address, expected in ((depositor, amount), (counterparty, 0), (PTLC_CONTRACT, 0)):
            held = self._network.ask("ledger.getAccountInfoByAddress", address)["balanceInfoMap"].get(ZNN)
            require((int(held["balance"]) if held else 0) == expected, "An account's ZNN is not where the outcome says")
        note("ZNN_MOVED", amount=amount, momentum=unlock["confirmationDetail"]["momentumHeight"])
