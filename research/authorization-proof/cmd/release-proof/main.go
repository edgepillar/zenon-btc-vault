package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func run(args []string) error {
	switch {
	case len(args) == 3 && args[0] == "benchmark" && (args[1] == "direct" || args[1] == "segments"):
		return benchmark(args[1], args[2])
	case len(args) == 3 && args[0] == "prove":
		return writeReleaseProof(args[1], args[2], "", "")
	case len(args) == 4 && args[0] == "prove":
		return writeReleaseProof(args[1], args[2], args[3], "")
	case len(args) == 5 && args[0] == "prove":
		return writeReleaseProof(args[1], args[2], args[3], args[4])
	case len(args) == 4 && args[0] == "select-taproot":
		return printTaprootInstance(args[1], args[2], args[3])
	case len(args) == 3 && args[0] == "select-accepted":
		return printAcceptedInstance(args[1], args[2])
	case len(args) == 3 && args[0] == "check-payable-paths":
		return printPayableStatePaths(args[1], args[2])
	case len(args) == 3 && args[0] == "check-payable-settlement-paths":
		return printPayableJoinedPaths(args[1], args[2])
	case len(args) == 4 && args[0] == "select-registration":
		return printRegistrationInstance(args[1], args[2], args[3])
	case len(args) == 5 && args[0] == "select-payable-registration":
		return printPayableRegisteredInstance(args[1], args[2], args[3], args[4])
	case len(args) == 9 && args[0] == "prove-payable-devnet":
		return writePayableProofB(args[1], args[2], args[3], args[4], args[5], args[6], args[7], args[8])
	case len(args) == 5 && args[0] == "verify-payable-devnet":
		return readPayableProofB(args[1], args[2], args[3], args[4])
	case len(args) == 6 && args[0] == "stage-payable-sp1":
		return stagePayableSP1(args[1], args[2], args[3], args[4], args[5])
	case len(args) == 5 && args[0] == "praxis-plan-payable-sp1":
		return planPayableSP1Praxis(args[1], args[2], args[3], args[4])
	case len(args) == 6 && args[0] == "verify-payable-sp1":
		return verifyPayableSP1(args[1], args[2], args[3], args[4], args[5])
	case len(args) == 7 && args[0] == "praxis-select-payable-sp1":
		return selectPayablePraxis(args[1], args[2], args[3], args[4], args[5], args[6])
	case len(args) == 8 && args[0] == "praxis-encrypt-payable-sp1":
		progress, closeProgress := openPraxisProgress()
		defer closeProgress()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return encryptPayablePraxis(ctx, args[1], args[2], args[3], args[4], args[5], args[6], args[7], progress)
	case len(args) == 12 && args[0] == "praxis-decrypt-payable-sp1":
		progress, closeProgress := openPraxisProgress()
		defer closeProgress()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return decryptPayablePraxis(ctx, args[1], args[2], args[3], args[4], args[5], args[6],
			args[7], args[8], args[9], args[10], args[11], progress)
	case len(args) == 2 && args[0] == "prepare-registered":
		return prepareRegisteredSetup(args[1])
	case len(args) == 4 && args[0] == "praxis-prepare-wrapper":
		return preparePraxisWrapper(args[1], args[2], args[3])
	case len(args) == 4 && args[0] == "praxis-plan":
		return planReleasePraxis(args[1], args[2], args[3], nil)
	case len(args) == 5 && args[0] == "praxis-plan-sp1":
		return planSP1ReleasePraxis(args[1], args[2], args[3], args[4])
	case len(args) == 4 && args[0] == "praxis-check-header":
		return planReleasePraxis(args[1], args[2], args[3], os.Stdin)
	case len(args) == 6 && args[0] == "praxis-encrypt", len(args) == 7 && args[0] == "praxis-encrypt-pending":
		progress, closeProgress := openPraxisProgress()
		defer closeProgress()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		proposalSHA := ""
		if len(args) == 7 {
			if _, err := decodeDigest(args[6]); err != nil {
				return err
			}
			proposalSHA = args[6]
		}
		return encryptReleasePraxis(ctx, args[1], args[2], args[3], args[4], args[5], proposalSHA, progress)
	case len(args) == 11 && args[0] == "praxis-decrypt":
		progress, closeProgress := openPraxisProgress()
		defer closeProgress()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return decryptReleasePraxis(ctx, args[1], args[2], args[3], args[4], args[5], args[6], args[7], args[8], args[9], args[10], progress)
	case len(args) == 7 && args[0] == "prove-registered":
		return writeRegisteredProof(args[1], args[2], args[3], args[4], args[5], args[6])
	case len(args) == 5 && args[0] == "prove-accepted":
		c, err := loadAcceptedRelease(args[1], args[2])
		if err != nil {
			return err
		}
		return writeProof(c, "accepted-checkpoint-replay", args[3], args[4])
	case len(args) == 5 && args[0] == "verify":
		return readReleaseProof(args[1], args[2], args[3], args[4])
	case len(args) == 5 && args[0] == "verify-registered-sp1":
		return verifyRegisteredSP1Proof(args[1], args[2], args[3], args[4])
	default:
		return errors.New("use a documented release proof command")
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Release proof command failed: %v\n", err)
		os.Exit(1)
	}
}
