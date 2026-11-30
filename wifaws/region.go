package wifaws

import (
	"fmt"
	"regexp"
	"strings"
)

// regionPattern is a commercial region (eu-central-1, ap-southeast-4) or a GovCloud
// one (us-gov-west-1): the partitions whose STS endpoint is sts.<region>.amazonaws.com.
var regionPattern = regexp.MustCompile(`^(?:[a-z]{2}|us-gov)-[a-z]+-\d+$`)

// validateRegion refuses a region whose STS host the Nexus backend does not replay.
// The backend accepts only sts.<region>.amazonaws.com, so the China partition
// (amazonaws.com.cn), the ISO partitions and the European Sovereign Cloud
// (amazonaws.eu) can only fail later and less clearly - and a malformed value
// would otherwise be interpolated into the host the request is signed for.
func validateRegion(region string) error {
	if strings.HasPrefix(region, "cn-") {
		return fmt.Errorf("wifaws: region %q is in the AWS China partition, whose STS endpoint (amazonaws.com.cn) Nexus does not accept", region)
	}
	if !regionPattern.MatchString(region) {
		return fmt.Errorf("wifaws: region %q is not an AWS commercial or GovCloud region (such as eu-central-1); Nexus accepts STS requests for sts.<region>.amazonaws.com only", region)
	}
	return nil
}
