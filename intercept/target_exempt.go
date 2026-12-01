package intercept

import (
	"fmt"
	"net/netip"

	"github.com/Autumn-27/artex/internal/netguard"
)

// ValidateExemptionHost checks the host of an entry an operator adds to the
// target-gate exemption list. host is expected in normalised form.
//
// An exemption on a name is resolved at check time and is void when the name
// resolves to a private, loopback, link-local or unspecified address. An IP
// literal is never resolved, so that rule cannot protect it and the literal is
// checked here instead. A private unicast address is allowed: an internal
// service the operator names on purpose (10.0.0.5:8080). Loopback, link-local
// (169.254.0.0/16 holds the cloud metadata address 169.254.169.254; fe80::/10),
// unspecified and multicast addresses are never accepted, nor are the metadata
// addresses outside the link-local ranges. A host that is not an IP literal
// passes: names are the void rule's business.
//
// The classification is the shared internal/netguard one, so an exemption
// cannot forgive a range the other outbound guards refuse.
func ValidateExemptionHost(host string) error {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	addr = addr.Unmap().WithZone("")
	switch {
	case addr.IsLoopback():
		return fmt.Errorf("%s is a loopback address and can never be exempt from target approval", host)
	case addr.IsUnspecified():
		return fmt.Errorf("%s is the unspecified address and can never be exempt from target approval", host)
	case addr.IsLinkLocalUnicast():
		return fmt.Errorf("%s is a link-local (metadata range) address and can never be exempt from target approval", host)
	case addr.IsMulticast():
		return fmt.Errorf("%s is a multicast address and can never be exempt from target approval", host)
	}
	if netguard.IsMetadata(addr) || netguard.IsSensitive(addr) {
		return fmt.Errorf("%s is a loopback, metadata or otherwise sensitive address and can never be exempt from target approval", host)
	}
	return nil
}
