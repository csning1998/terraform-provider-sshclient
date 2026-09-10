package knownhosts

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"gitlab.com/csning1998-lab/terraform/terraform-provider-sshclient/sshops/internal/logging"
)

// WaitForHostsReachable retries a TCP dial and SSH handshake against every host bounded by budget
// in parallel. Unlike ScanKnownHosts, WaitForHostsReachable never writes a known_hosts file or
// records a host key. WaitForHostsReachable discards the key material from each handshake and
// never trusts any received host key.
func WaitForHostsReachable(
	ctx context.Context,
	hosts []string,
	budget, dialTimeout, interval time.Duration,
	out logging.Logger,
) error {
	if len(hosts) == 0 {
		return fmt.Errorf("sshops: no hosts provided")
	}

	errs := make([]error, len(hosts))
	sem := make(chan struct{}, maxConcurrentScans)
	var wg sync.WaitGroup
	for i, host := range hosts {
		select {
		case <-ctx.Done():
			errs[i] = ctx.Err()
			continue
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			_, errs[i] = ScanHostKey(ctx, host, true, budget, dialTimeout, interval, out)
		}(i, host)
	}
	wg.Wait()

	var failures []error
	for i, host := range hosts {
		if errs[i] != nil {
			out.Print(logging.Error, "Timed out waiting for "+host)
			failures = append(failures, fmt.Errorf("%s: %w", host, errs[i]))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("sshops: %d hosts never became reachable: %w", len(failures), errors.Join(failures...))
	}

	out.Print(logging.OK, "All hosts reachable.")
	return nil
}
