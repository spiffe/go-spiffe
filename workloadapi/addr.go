package workloadapi

import (
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	// SocketEnv is the environment variable holding the default Workload API
	// address.
	SocketEnv = "SPIFFE_ENDPOINT_SOCKET"
)

func GetDefaultAddress() (string, bool) {
	return os.LookupEnv(SocketEnv)
}

// ValidateAddress validates that the provided address
// can be parsed to a gRPC target string for dialing
// a Workload API endpoint exposed as either a Unix
// Domain Socket or TCP socket.
func ValidateAddress(addr string) error {
	_, err := TargetFromAddress(addr)
	return err
}

// TargetFromAddress parses the endpoint address and returns a gRPC target
// string for dialing.
func TargetFromAddress(addr string) (string, error) {
	u, err := url.Parse(addr)
	if err != nil {
		return "", errors.New("workload endpoint socket is not a valid URI: " + err.Error())
	}
	// url.Parse drops an empty fragment, so a trailing "#" would slip
	// past the fragment checks below; refuse it on the raw address.
	if strings.Contains(addr, "#") && u.Fragment == "" {
		switch u.Scheme {
		case "tcp":
			return "", errors.New("workload endpoint tcp socket URI must not include a fragment")
		case "unix":
			return "", errors.New("workload endpoint unix socket URI must not include a fragment")
		case "npipe":
			return "", errors.New("workload endpoint named pipe URI must not include a fragment")
		}
	}
	return parseTargetFromURLAddr(u)
}

func parseTargetFromURLAddr(u *url.URL) (string, error) {
	if u.Scheme == "tcp" {
		switch {
		case u.Opaque != "":
			return "", errors.New("workload endpoint tcp socket URI must not be opaque")
		case u.User != nil:
			return "", errors.New("workload endpoint tcp socket URI must not include user info")
		case u.Host == "":
			return "", errors.New("workload endpoint tcp socket URI must include a host")
		case u.Path != "":
			return "", errors.New("workload endpoint tcp socket URI must not include a path")
		case u.RawQuery != "" || u.ForceQuery:
			return "", errors.New("workload endpoint tcp socket URI must not include query values")
		case u.Fragment != "":
			return "", errors.New("workload endpoint tcp socket URI must not include a fragment")
		}

		ip := net.ParseIP(u.Hostname())
		if ip == nil {
			return "", errors.New("workload endpoint tcp socket URI host component must be an IP:port")
		}
		port := u.Port()
		if port == "" {
			return "", errors.New("workload endpoint tcp socket URI host component must include a port")
		}
		// url.Parse only checks that the port is numeric, so a port that
		// cannot be dialed (0 or above 65535) would otherwise pass
		// validation and only fail when the endpoint is dialed.
		if portNum, err := strconv.ParseUint(port, 10, 16); err != nil || portNum == 0 {
			return "", errors.New("workload endpoint tcp socket URI host component must include a valid port")
		}

		return net.JoinHostPort(ip.String(), port), nil
	}

	return parseTargetFromURLAddrOS(u)
}
