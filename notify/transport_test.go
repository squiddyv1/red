package notify

import "testing"

// Cloning the default transport kept ProxyFromEnvironment, so the dial guard saw
// the proxy address instead of the configured target; a link-local webhook could
// then be fetched through that proxy. Notifications must connect directly.
func TestNotifyTransportIgnoresEnvironmentProxy(t *testing.T) {
	if notifyTransport.Proxy != nil {
		t.Fatal("notification transport must dial the target, not an environment proxy")
	}
}
