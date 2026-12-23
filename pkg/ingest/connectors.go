package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const defaultMaxFetchBytes = 256 * 1024

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// UploadConnector ingests operator-uploaded text, specs, or raster PNG/WebP mockups.
type UploadConnector struct {
	MaxBytes             int
	DisallowBinaryImages bool
}

func (c *UploadConnector) ID() string        { return "builtin-upload" }
func (c *UploadConnector) Kind() SourceKind  { return SourceUpload }
func (c *UploadConnector) CanHandle(u string) bool {
	return u == "" || strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "upload://")
}

func (c *UploadConnector) FetchSnapshot(_ context.Context, req FetchRequest) (SourceSnapshot, error) {
	maxBytes := c.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxFetchBytes
	}
	if len(req.Content) > maxBytes || len(req.Data) > maxBytes {
		return SourceSnapshot{}, fmt.Errorf("ingest/upload: payload exceeds %d bytes", maxBytes)
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "Uploaded Context"
	}
	ct := strings.ToLower(strings.TrimSpace(req.ContentType))
	if len(req.Data) > 0 {
		if ct == "" {
			ct = "text/plain"
		}
		media, _, err := mime.ParseMediaType(ct)
		if err != nil {
			return SourceSnapshot{}, fmt.Errorf("ingest/upload: invalid content type %q", ct)
		}
		switch media {
		case "image/png", "image/webp":
			if c.DisallowBinaryImages {
				return SourceSnapshot{}, errors.New("ingest/upload: binary image uploads are disallowed")
			}
			ct = media
		case "text/plain", "text/markdown", "application/json":
			ct = media
		default:
			return SourceSnapshot{}, fmt.Errorf("ingest/upload: disallowed content type %q", media)
		}
		_, isImg, isMismatch := classifyArtifactBytes(ct, req.Data)
		if isImg {
			if c.DisallowBinaryImages {
				return SourceSnapshot{}, errors.New("ingest/upload: binary image uploads are disallowed")
			}
			if isMismatch {
				return SourceSnapshot{}, errors.New("ingest/upload: binary image bytes declared as text/json")
			}
		} else if isMismatch {
			return SourceSnapshot{}, errors.New("ingest/upload: binary payload bytes do not match declared content type")
		}
	}
	body := strings.TrimSpace(req.Content)
	if body == "" && len(req.Data) > 0 && (strings.HasPrefix(ct, "text/") || ct == "application/json") {
		body = string(req.Data)
	}
	summary := body
	if len(summary) > 512 {
		summary = summary[:512]
	}
	rev := strings.TrimSpace(req.Revision)
	if rev == "" {
		rev = "upload-v1"
	}
	uri := strings.TrimSpace(req.URL)
	if uri == "" {
		uri = "upload://" + title
	}
	return SourceSnapshot{
		Kind:                SourceUpload,
		CanonicalURI:        uri,
		ExternalRevision:    rev,
		Title:               title,
		SanitizedSummary:    summary,
		RawFramedText:       body,
		ArtifactData:        req.Data,
		ArtifactContentType: ct,
	}, nil
}

// classifyArtifactBytes sniffs payload bytes against the declared media type so callers
// cannot bypass binary-image rejection or OCR inspection by spoofing ContentType as text/JSON.
func classifyArtifactBytes(declaredCT string, data []byte) (effectiveMedia string, isImage bool, isBinaryMismatch bool) {
	declared := strings.ToLower(strings.TrimSpace(declaredCT))
	if media, _, err := mime.ParseMediaType(declared); err == nil {
		declared = media
	}
	declaredImage := strings.HasPrefix(declared, "image/")
	declaredTextOrJSON := declared == "" || strings.HasPrefix(declared, "text/") || declared == "application/json"

	if len(data) == 0 {
		return declared, declaredImage, false
	}

	sniffed := ""
	switch {
	case bytes.HasPrefix(data, []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}),
		bytes.HasPrefix(data, []byte{0x89, 0x50, 0x4e, 0x47}):
		sniffed = "image/png"
	case len(data) >= 12 && bytes.HasPrefix(data, []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		sniffed = "image/webp"
	case bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}):
		sniffed = "image/jpeg"
	case bytes.HasPrefix(data, []byte("GIF87a")), bytes.HasPrefix(data, []byte("GIF89a")):
		sniffed = "image/gif"
	case bytes.HasPrefix(data, []byte("%PDF-")):
		sniffed = "application/pdf"
	default:
		if media, _, err := mime.ParseMediaType(http.DetectContentType(data)); err == nil {
			sniffed = media
		}
	}

	sniffedImage := strings.HasPrefix(sniffed, "image/")
	if declaredImage || sniffedImage {
		eff := declared
		if sniffedImage {
			eff = sniffed
		}
		return eff, true, declaredTextOrJSON
	}

	if declaredTextOrJSON {
		if sniffed != "" && !strings.HasPrefix(sniffed, "text/") && sniffed != "application/json" {
			return sniffed, false, true
		}
		if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			return "application/octet-stream", false, true
		}
	}

	return declared, false, false
}

// VCSChangeConnector fetches read-only pull/merge request context from configured VCS hosts.
type VCSChangeConnector struct {
	Client            *http.Client
	AllowPrivateHosts bool
	AllowedHosts      []string
	MaxBytes          int
}

func (c *VCSChangeConnector) ID() string       { return "builtin-vcs-change" }
func (c *VCSChangeConnector) Kind() SourceKind { return SourceVCSChange }
func (c *VCSChangeConnector) CanHandle(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func (c *VCSChangeConnector) FetchSnapshot(ctx context.Context, req FetchRequest) (SourceSnapshot, error) {
	body, resolvedRev, err := fetchSSRFGuardedText(ctx, c.Client, req.URL, c.AllowPrivateHosts, c.AllowedHosts, c.MaxBytes)
	if err != nil {
		return SourceSnapshot{}, err
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "VCS Change Reference"
	}
	rev := strings.TrimSpace(req.Revision)
	if rev == "" {
		rev = resolvedRev
	}
	summary := body
	if len(summary) > 512 {
		summary = summary[:512]
	}
	return SourceSnapshot{
		Kind:             SourceVCSChange,
		CanonicalURI:     strings.TrimSpace(req.URL),
		ExternalRevision: rev,
		Title:            title,
		SanitizedSummary: summary,
		RawFramedText:    body,
	}, nil
}

// APIContractConnector fetches OpenAPI, Protobuf, or schema documents with strict SSRF protection.
type APIContractConnector struct {
	Client            *http.Client
	AllowPrivateHosts bool
	AllowedHosts      []string
	MaxBytes          int
}

func (c *APIContractConnector) ID() string       { return "builtin-api-contract" }
func (c *APIContractConnector) Kind() SourceKind { return SourceAPIContract }
func (c *APIContractConnector) CanHandle(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func (c *APIContractConnector) FetchSnapshot(ctx context.Context, req FetchRequest) (SourceSnapshot, error) {
	body, resolvedRev, err := fetchSSRFGuardedText(ctx, c.Client, req.URL, c.AllowPrivateHosts, c.AllowedHosts, c.MaxBytes)
	if err != nil {
		return SourceSnapshot{}, err
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "API Contract Specification"
	}
	rev := strings.TrimSpace(req.Revision)
	if rev == "" {
		rev = resolvedRev
	}
	summary := body
	if len(summary) > 512 {
		summary = summary[:512]
	}
	return SourceSnapshot{
		Kind:             SourceAPIContract,
		CanonicalURI:     strings.TrimSpace(req.URL),
		ExternalRevision: rev,
		Title:            title,
		SanitizedSummary: summary,
		RawFramedText:    body,
	}, nil
}

func fetchSSRFGuardedText(ctx context.Context, hc *http.Client, rawURL string, allowPrivate bool, allowedHosts []string, maxBytes int) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return "", "", errors.New("ingest: invalid HTTP(S) URL")
	}
	host := strings.ToLower(u.Hostname())
	explicitAllowed := false
	for _, ah := range allowedHosts {
		if strings.EqualFold(strings.TrimSpace(ah), host) {
			explicitAllowed = true
			break
		}
	}
	skipPrivateCheck := allowPrivate || explicitAllowed
	var pinnedAddrs []netip.Addr
	if !skipPrivateCheck {
		pinnedAddrs, err = resolvePublicAddrs(ctx, host)
		if err != nil {
			return "", "", err
		}
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxFetchBytes
	}

	var clientCopy http.Client
	if hc != nil {
		clientCopy = *hc
	}
	if clientCopy.Timeout <= 0 {
		clientCopy.Timeout = 15 * time.Second
	}
	// Never follow redirects across origins or into private networks.
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if clientCopy.Transport == nil && !skipPrivateCheck {
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.DialContext = func(dialCtx context.Context, network, address string) (net.Conn, error) {
			dialHost, dialPort, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return nil, fmt.Errorf("ingest: invalid dial address %q: %w", address, splitErr)
			}
			addrs := pinnedAddrs
			if !strings.EqualFold(dialHost, host) || len(addrs) == 0 {
				var lookupErr error
				addrs, lookupErr = resolvePublicAddrs(dialCtx, dialHost)
				if lookupErr != nil {
					return nil, lookupErr
				}
			}
			var lastErr error
			for _, ip := range addrs {
				if isDisallowedAddr(ip) {
					return nil, fmt.Errorf("ingest: resolved disallowed IP %s for %q", ip, dialHost)
				}
				conn, dialErr := dialer.DialContext(dialCtx, network, net.JoinHostPort(ip.Unmap().String(), dialPort))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("ingest: no public IP resolved for %q", dialHost)
			}
			return nil, lastErr
		}
		clientCopy.Transport = tr
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", err
	}
	resp, err := clientCopy.Do(req)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", "", fmt.Errorf("ingest: redirects are blocked (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("ingest: remote fetch HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxBytes)+1))
	if err != nil {
		return "", "", err
	}
	if len(data) > maxBytes {
		return "", "", fmt.Errorf("ingest: remote payload exceeds %d bytes", maxBytes)
	}
	rev := strings.TrimSpace(resp.Header.Get("ETag"))
	if rev == "" {
		rev = "fetched"
	}
	return string(data), rev, nil
}

func resolvePublicAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return nil, fmt.Errorf("ingest: blocked private host %q", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isDisallowedAddr(addr) {
			return nil, fmt.Errorf("ingest: blocked private/loopback IP %s", addr)
		}
		return []netip.Addr{addr.Unmap()}, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("ingest: resolve host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("ingest: no IP addresses resolved for %q", host)
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if isDisallowedAddr(ip) {
			return nil, fmt.Errorf("ingest: resolved disallowed IP %s for %q", ip, host)
		}
		out = append(out, ip.Unmap())
	}
	return out, nil
}

func isDisallowedAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr)
}
