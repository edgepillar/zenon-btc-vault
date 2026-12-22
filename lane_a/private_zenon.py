"""Write the genesis file of a private Zenon network for a Lane A swap.

    python3 -m lane_a.private_zenon --terms terms.json --pillar z1… --depositor z1… --counterparty z1…

Zenon has no public testnet, so the parties bring a network of their own. The
file activates the PTLC contract, holds the counterparty's ZNN, and fuses QSR
for the plasma of both parties' blocks. Every node of the network needs the same
file. One pillar makes all Momentums, so its operator decides what the chain
holds, and the ZNN on it is worth nothing.
"""

import argparse
import json
from pathlib import Path
import time

from lane_a.swap import Terms
from regtest import RegtestError, require

ZNN, QSR = "zts1znnxxxxxxxxxxxxx9z4ulx", "zts1qsrxxxxxxxxxxxxxmrhjll"
PILLAR_CONTRACT = "z1qxemdeddedxpyllarxxxxxxxxxxxxxxxsy3fmg"
PLASMA_CONTRACT = "z1qxemdeddedxplasmaxxxxxxxxxxxxxxxxsctrp"
PTLC_CONTRACT = "z1qxemdeddedxptlcxxxxxxxxxxxxxxxxx6lqady"
TOKEN_CONTRACT = "z1qxemdeddedxt0kenxxxxxxxxxxxxxxxxh9amk0"
PTLC_SPORK = "e59f1e97f1096a18c2bc8421345b2633b11b839adb153e96dc65034c95f83f8d"
UNIT = 10 ** 8
# What every pillar stakes, and enough fused QSR for the plasma of any three blocks of a wallet.
PILLAR_ZNN, WALLET_QSR = 15_000 * UNIT, 105 * UNIT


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


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--terms", type=Path, required=True, help="the swap's terms")
    parser.add_argument("--pillar", required=True, metavar="ADDRESS", help="the account that makes the Momentums")
    parser.add_argument("--depositor", required=True, metavar="ADDRESS")
    parser.add_argument("--counterparty", required=True, metavar="ADDRESS")
    args = parser.parse_args()
    try:
        terms = Terms.load(args.terms)
        require(terms.znn_token == ZNN, "The network has no other token than ZNN to swap")
        accounts = {args.pillar, args.depositor, args.counterparty}
        require(len(accounts) == 3, "The pillar and the parties need an account each")
    except (RegtestError, OSError, ValueError, KeyError, TypeError) as error:
        parser.error(f"cannot use the terms: {error}")
    print(json.dumps(genesis(terms.zenon_chain_id, args.pillar, {
        args.depositor: 0, args.counterparty: int(terms.znn_amount)}), indent=2))


if __name__ == "__main__":
    main()
