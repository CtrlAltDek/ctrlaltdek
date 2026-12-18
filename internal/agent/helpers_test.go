package agent_test

import "github.com/ctrlaltdek/ctrlaltdek/internal/broker"

func brokerDecide(digest string) broker.DecideRequest {
	return broker.DecideRequest{Choice: "once", EffectiveDigest: digest}
}
