package message

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/dwlfrth/muxx/dns"
)

// ../rfc/8601:577

// AuthResults is an Authentication-Results header, see RFC 8601.
type AuthResults struct {
	Hostname string
	// Optional version of Authentication-Results header, assumed "1" when absent,
	// which is common.
	Version string
	Comment string       // If not empty, header comment without "()", added after Hostname.
	Methods []AuthMethod // Can be empty, in case of "none".
}

// ../rfc/8601:598

// AuthMethod is a result for one authentication method.
//
// Example encoding in the header: "spf=pass smtp.mailfrom=example.net".
type AuthMethod struct {
	// E.g. "dkim", "spf", "iprev", "auth".
	Method  string
	Version string // For optional method version. "1" is implied when missing, which is common.
	Result  string // Each method has a set of known values, e.g. "pass", "temperror", etc.
	Comment string // Optional, message header comment.
	Reason  string // Optional.
	Props   []AuthProp
}

// ../rfc/8601:606

// AuthProp describes properties for an authentication method.
// Each method has a set of known properties.
// Encoded in the header as "type.property=value", e.g. "smtp.mailfrom=example.net"
// for spf.
type AuthProp struct {
	// Valid values maintained at https://www.iana.org/assignments/email-auth/email-auth.xhtml
	Type     string
	Property string
	Value    string
	// Whether value is address-like (localpart@domain, or domain). Or another value,
	// which is subject to escaping.
	IsAddrLike bool
	Comment    string // If not empty, header comment without "()", added after Value.
}

// MakeAuthProp is a convenient way to make an AuthProp.
func MakeAuthProp(typ, property, value string, isAddrLike bool, Comment string) AuthProp {
	return AuthProp{typ, property, value, isAddrLike, Comment}
}

// todo future: we could store fields as dns.Domain, and when we encode as non-ascii also add the ascii version as a comment.

// Header returns an Authentication-Results header, possibly spanning multiple
// lines, always ending in crlf.
func (h AuthResults) Header() string {
	// Escaping of values: ../rfc/8601:684 ../rfc/2045:661

	optComment := func(s string) string {
		if s != "" {
			return " (" + s + ")"
		}
		return s
	}

	w := &HeaderWriter{}
	w.Add("", "Authentication-Results:"+optComment(h.Comment)+" "+value(h.Hostname, false)+";")
	for i, m := range h.Methods {
		w.Newline()

		tokens := []string{}
		addf := func(format string, args ...any) {
			s := fmt.Sprintf(format, args...)
			tokens = append(tokens, s)
		}
		addf("%s=%s", m.Method, m.Result)
		if m.Comment != "" && (m.Reason != "" || len(m.Props) > 0) {
			addf("(%s)", m.Comment)
		}
		if m.Reason != "" {
			addf("reason=%s", value(m.Reason, false))
		}
		for _, p := range m.Props {
			v := value(p.Value, p.IsAddrLike)
			addf("%s.%s=%s%s", p.Type, p.Property, v, optComment(p.Comment))
		}
		for j, t := range tokens {
			var sep string
			if j > 0 {
				sep = " "
			}
			if j == len(tokens)-1 && i < len(h.Methods)-1 {
				t += ";"
			}
			w.Add(sep, t)
		}
	}
	return w.String()
}

// HideAuthResults renames the Authentication-Results headers in a received message
// that claim to be from one of hosts, which must be done before adding our own:
// anyone can add them, and mail clients would believe them. The size of the message
// stays the same. headerSize is the size of the header section, as in
// Part.BodyOffset. ../rfc/8601:1521
func HideAuthResults(f interface {
	io.ReaderAt
	io.WriterAt
}, headerSize int64, hosts ...dns.Domain) (n int, rerr error) {
	buf := make([]byte, headerSize)
	if _, err := f.ReadAt(buf, 0); err != nil && err != io.EOF {
		return 0, fmt.Errorf("reading headers: %v", err)
	}
	const name, hidden = "authentication-results", "X-Invalid-Auth-Results"
	for o := 0; o < len(buf); {
		// Find end of field, including lines that continue it.
		end := o
		for {
			i := bytes.IndexByte(buf[end:], '\n')
			if i < 0 {
				end = len(buf)
				break
			}
			end += i + 1
			if end >= len(buf) || buf[end] != ' ' && buf[end] != '\t' {
				break
			}
		}
		key, v, _ := strings.Cut(string(buf[o:end]), ":")
		if strings.EqualFold(strings.TrimRight(key, " \t"), name) {
			v = RemoveComments(strings.NewReplacer("\r", "", "\n", "").Replace(v))
			v = strings.ReplaceAll(v, `\`, "") // Quoted-pairs, as in "mail\.example\.org".
			var ours bool
			if strings.Contains(v, "(") || strings.Count(v, `"`)%2 == 1 {
				// The comments could not be removed, so we cannot tell which word is the id, and
				// a mail client may read it differently: naming one of hosts anywhere is enough.
				lv := strings.ToLower(v)
				ours = slices.ContainsFunc(hosts, func(d dns.Domain) bool {
					return d.ASCII != "" && strings.Contains(lv, d.ASCII) || d.Unicode != "" && strings.Contains(lv, strings.ToLower(d.Unicode))
				})
			} else {
				v, _, _ = strings.Cut(v, ";")
				id := strings.Trim(strings.TrimSpace(v), `"`)
				if t := strings.Fields(id); len(t) > 0 {
					id = strings.Trim(t[0], `"`) // Without version.
				}
				d, err := dns.ParseDomain(strings.TrimSuffix(id, "."))
				ours = err == nil && slices.Contains(hosts, d)
			}
			if ours {
				if _, err := f.WriteAt([]byte(hidden), int64(o)); err != nil {
					return n, fmt.Errorf("renaming header: %v", err)
				}
				n++
			}
		}
		o = end
	}
	return n, nil
}

func value(s string, isAddrLike bool) string {
	quote := s == ""
	for _, c := range s {
		// utf-8 does not have to be quoted. ../rfc/6532:242
		// Characters outside of tokens do. ../rfc/2045:661
		if c <= ' ' || c == 0x7f || (c == '@' && !isAddrLike) || strings.ContainsRune(`()<>,;:\\"/[]?= `, c) {
			quote = true
			break
		}
	}
	if !quote {
		return s
	}
	var r strings.Builder
	r.WriteString(`"`)
	for _, c := range s {
		// A quoted-string cannot have control characters, a CR could break the header. ../rfc/5322:735
		if c < ' ' && c != '\t' || c == 0x7f {
			continue
		}
		if c == '"' || c == '\\' {
			r.WriteString("\\")
		}
		r.WriteRune(c)
	}
	r.WriteString(`"`)
	return r.String()
}
