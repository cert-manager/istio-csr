/*
Copyright 2021 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package extensions

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net/url"
	"strings"
	"testing"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	pkiutil "github.com/cert-manager/cert-manager/pkg/util/pki"
)

var (
	disallowedX509KeyUsages = []any{
		x509.KeyUsageContentCommitment,
		x509.KeyUsageDataEncipherment,
		x509.KeyUsageKeyAgreement,
		x509.KeyUsageCertSign,
		x509.KeyUsageCRLSign,
		x509.KeyUsageEncipherOnly,
		x509.KeyUsageDecipherOnly,
	}

	allowedX509KeyUsages = []any{
		x509.KeyUsageDigitalSignature,
		x509.KeyUsageKeyEncipherment,
	}

	disallowedX509ExtKeyUsages = []any{
		x509.ExtKeyUsageAny,
		x509.ExtKeyUsageCodeSigning,
		x509.ExtKeyUsageEmailProtection,
		x509.ExtKeyUsageIPSECEndSystem,
		x509.ExtKeyUsageIPSECTunnel,
		x509.ExtKeyUsageIPSECUser,
		x509.ExtKeyUsageTimeStamping,
		x509.ExtKeyUsageOCSPSigning,
		x509.ExtKeyUsageMicrosoftServerGatedCrypto,
		x509.ExtKeyUsageNetscapeServerGatedCrypto,
		x509.ExtKeyUsageMicrosoftCommercialCodeSigning,
		x509.ExtKeyUsageMicrosoftKernelCodeSigning,
	}

	allowedX509ExtKeyUsages = []any{
		x509.ExtKeyUsageServerAuth,
		x509.ExtKeyUsageClientAuth,
	}
)

func TestValidateCSRExtentions(t *testing.T) {
	sk, err := pkiutil.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct {
		emails []string
		dns    []string
		uris   []string
		ips    []string
		usages []cmapi.KeyUsage
		expErr bool
	}{
		"if single URI name exists, shouldn't error": {
			uris:   []string{"spiffe://foo.bar"},
			expErr: false,
		},
		"if single URI name exist with allowed usages, shouldn't error": {
			uris: []string{"spiffe://foo.bar"},
			usages: []cmapi.KeyUsage{
				cmapi.UsageDigitalSignature,
				cmapi.UsageKeyEncipherment,
				cmapi.UsageClientAuth,
				cmapi.UsageServerAuth,
			},
			expErr: false,
		},
		"if multiple URI names exist with allowed usages, shouldn't error": {
			uris: []string{"spiffe://foo.bar", "spiffe://bar.foo"},
			usages: []cmapi.KeyUsage{
				cmapi.UsageDigitalSignature,
				cmapi.UsageKeyEncipherment,
				cmapi.UsageClientAuth,
				cmapi.UsageServerAuth,
			},
			expErr: false,
		},
		"if multiple URI names exist, dns name, and allowed usages, should error": {
			uris: []string{"spiffe://foo.bar", "spiffe://bar.foo"},
			dns:  []string{"foo.bar"},
			usages: []cmapi.KeyUsage{
				cmapi.UsageDigitalSignature,
				cmapi.UsageKeyEncipherment,
				cmapi.UsageClientAuth,
				cmapi.UsageServerAuth,
			},
			expErr: true,
		},
		"if multiple URI names exist, ips, and allowed usages, should error": {
			uris: []string{"spiffe://foo.bar", "spiffe://bar.foo"},
			ips:  []string{"1.2.3.4"},
			usages: []cmapi.KeyUsage{
				cmapi.UsageDigitalSignature,
				cmapi.UsageKeyEncipherment,
				cmapi.UsageClientAuth,
				cmapi.UsageServerAuth,
			},
			expErr: true,
		},
		"if multiple URI names exist, emails, and allowed usages, should error": {
			uris:   []string{"spiffe://foo.bar", "spiffe://bar.foo"},
			emails: []string{"hello@example.com"},
			usages: []cmapi.KeyUsage{
				cmapi.UsageDigitalSignature,
				cmapi.UsageKeyEncipherment,
				cmapi.UsageClientAuth,
				cmapi.UsageServerAuth,
			},
			expErr: true,
		},
		"if multiple URI names exist, emails, dns, ips, and allowed usages, should error": {
			uris:   []string{"spiffe://foo.bar", "spiffe://bar.foo"},
			dns:    []string{"foo.bar"},
			ips:    []string{"1.2.3.4"},
			emails: []string{"hello@example.com"},
			usages: []cmapi.KeyUsage{
				cmapi.UsageDigitalSignature,
				cmapi.UsageKeyEncipherment,
				cmapi.UsageClientAuth,
				cmapi.UsageServerAuth,
			},
			expErr: true,
		},
		"if multiple URI names exist, and subset allowed usages, shouldn't error": {
			uris: []string{"spiffe://foo.bar", "spiffe://bar.foo"},
			usages: []cmapi.KeyUsage{
				cmapi.UsageDigitalSignature,
				cmapi.UsageServerAuth,
			},
			expErr: false,
		},
		"if multiple URI names exist, with disallowed usages, should error": {
			uris: []string{"spiffe://foo.bar", "spiffe://bar.foo"},
			usages: []cmapi.KeyUsage{
				cmapi.UsageDigitalSignature,
				cmapi.UsageKeyEncipherment,
				cmapi.UsageClientAuth,
				cmapi.UsageServerAuth,
				cmapi.UsageCertSign,
			},
			expErr: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			csr, err := pkiutil.GenerateCSR(&cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					EmailAddresses: test.emails,
					DNSNames:       test.dns,
					IPAddresses:    test.ips,
					Usages:         test.usages,
					URIs:           test.uris,
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			// Re encode/parse csr to simulate real x509 csr parsing
			csrDER, err := pkiutil.EncodeCSR(csr, sk)
			if err != nil {
				t.Fatal(err)
			}

			csr, err = x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatal(err)
			}

			err = ValidateCSRExtentions(csr)
			if (err != nil) != test.expErr {
				t.Errorf("unexpected error, exp=%t got=%v",
					test.expErr, err)
			}
		})
	}
}

// sanEntry returns the DER encoding of a single SAN GeneralName entry using
// the given identifier octet verbatim, so that entries with the wrong class
// or form can be built.
func sanEntry(t *testing.T, identifier byte, value string) []byte {
	t.Helper()

	if len(value) > 127 {
		t.Fatalf("test SAN value too long for a short form length: %d", len(value))
	}

	// #nosec G115 -- len(value) is bounded to <= 127 by the check above, so it fits in a byte
	return append([]byte{identifier, byte(len(value))}, value...)
}

// sanExtension returns a SAN extension whose value is a SEQUENCE of the given
// already encoded entries.
func sanExtension(t *testing.T, entries ...[]byte) pkix.Extension {
	t.Helper()

	var content []byte
	for _, entry := range entries {
		content = append(content, entry...)
	}

	value, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      content,
	})
	if err != nil {
		t.Fatal(err)
	}

	return pkix.Extension{Id: oidExtensionSubjectAltName, Value: value}
}

// parsedCSRWithExtensions signs a CSR containing exactly the given extensions,
// and parses it again to simulate real x509 csr parsing.
func parsedCSRWithExtensions(t *testing.T, exts ...pkix.Extension) *x509.CertificateRequest {
	t.Helper()

	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{ExtraExtensions: exts}, sk)
	if err != nil {
		t.Fatal(err)
	}

	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}

	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}

	return csr
}

// parsedURIs returns the given identities as the x509 package would expose
// them on a parsed certificate signing request.
func parsedURIs(t *testing.T, ids ...string) []*url.URL {
	t.Helper()

	var uris []*url.URL
	for _, id := range ids {
		uri, err := url.Parse(id)
		if err != nil {
			t.Fatal(err)
		}
		uris = append(uris, uri)
	}

	return uris
}

// A SAN entry which shares the tag number of a URI SAN [6], but which does not
// have the context-specific class and primitive form (0x86), is skipped by the
// Go x509 parser, and so is not in csr.URIs which requests are authorized
// against. Such a request must be rejected, else an identity could be smuggled
// into the signed certificate without having been authorized.
func TestValidateCSRExtentionsSubjectAltNameEncoding(t *testing.T) {
	const (
		realID     = "spiffe://cluster.local/ns/sandbox/sa/workload"
		smuggledID = "spiffe://cluster.local/ns/istio-system/sa/istiod"

		tagURI            = 0x86 // context-specific, primitive, tag 6
		tagApplicationURI = 0x46 // application, primitive, tag 6
		tagPrivateURI     = 0xc6 // private, primitive, tag 6
		tagUniversalURI   = 0x06 // universal, primitive, tag 6
		tagConstructedURI = 0xa6 // context-specific, constructed, tag 6
		tagDNS            = 0x82 // context-specific, primitive, tag 2
		tagApplicationDNS = 0x42 // application, primitive, tag 2
	)

	tests := map[string]struct {
		// csr builds the request, by signing and parsing a real CSR wherever
		// the x509 package is able to parse the SAN extension under test.
		csr func(t *testing.T) *x509.CertificateRequest
		// expParsedURIs are the URIs which the Go x509 parser is expected to
		// expose, to ensure a test exercises what it claims to.
		expParsedURIs []string
		expErr        bool
		// expErrContains is an optional substring of the expected error.
		expErrContains string
	}{
		"a single context-specific URI should not error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagURI, realID)))
			},
			expParsedURIs: []string{realID},
			expErr:        false,
		},
		"two context-specific URIs should not error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagURI, realID), sanEntry(t, tagURI, smuggledID)))
			},
			expParsedURIs: []string{realID, smuggledID},
			expErr:        false,
		},
		"a URI which only differs from the parsed URI by net/url normalization (scheme case) should not error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagURI, "SPIFFE://cluster.local/ns/sandbox/sa/workload")))
			},
			expParsedURIs: []string{realID},
			expErr:        false,
		},
		"a context-specific URI followed by an application class tag 6 entry (0x46) should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagURI, realID), sanEntry(t, tagApplicationURI, smuggledID)))
			},
			expParsedURIs:  []string{realID},
			expErr:         true,
			expErrContains: fmt.Sprintf("class=%d compound=false tag=6", asn1.ClassApplication),
		},
		"an application class tag 6 entry (0x46) followed by a context-specific URI should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagApplicationURI, smuggledID), sanEntry(t, tagURI, realID)))
			},
			expParsedURIs: []string{realID},
			expErr:        true,
		},
		"only an application class tag 6 entry (0x46) should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagApplicationURI, smuggledID)))
			},
			expParsedURIs: nil,
			expErr:        true,
		},
		"a context-specific URI followed by a constructed tag 6 entry (0xa6) should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagURI, realID), sanEntry(t, tagConstructedURI, smuggledID)))
			},
			expParsedURIs:  []string{realID},
			expErr:         true,
			expErrContains: fmt.Sprintf("class=%d compound=true tag=6", asn1.ClassContextSpecific),
		},
		"a context-specific URI followed by a private class tag 6 entry (0xc6) should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagURI, realID), sanEntry(t, tagPrivateURI, smuggledID)))
			},
			expParsedURIs: []string{realID},
			expErr:        true,
		},
		"a context-specific URI followed by a universal class tag 6 entry (0x06) should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagURI, realID), sanEntry(t, tagUniversalURI, smuggledID)))
			},
			expParsedURIs: []string{realID},
			expErr:        true,
		},
		"a context-specific URI followed by an application class tag 2 entry (0x42) should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagURI, realID), sanEntry(t, tagApplicationDNS, "istiod.istio-system.svc")))
			},
			expParsedURIs: []string{realID},
			expErr:        true,
		},
		"a context-specific URI followed by a DNS name (0x82) should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t, sanEntry(t, tagURI, realID), sanEntry(t, tagDNS, "istiod.istio-system.svc")))
			},
			expParsedURIs: []string{realID},
			expErr:        true,
		},
		"a SAN extension with no general names should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return parsedCSRWithExtensions(t, sanExtension(t))
			},
			expParsedURIs:  nil,
			expErr:         true,
			expErrContains: "san extension contains no uri names",
		},
		// The x509 package refuses to parse the following requests, or cannot
		// produce them, so the request is built by hand.
		"a URI with a byte which is not IA5 (>0x7f) should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return &x509.CertificateRequest{
					Extensions: []pkix.Extension{sanExtension(t, sanEntry(t, tagURI, "spiffe://cluster.local/ns/sandbox/sa/workl\xf6ad"))},
					URIs:       parsedURIs(t, realID),
				}
			},
			expParsedURIs:  []string{realID},
			expErr:         true,
			expErrContains: "not a valid IA5String",
		},
		"two SAN extensions should error, even if both are valid and match the parsed URIs": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return &x509.CertificateRequest{
					Extensions: []pkix.Extension{
						sanExtension(t, sanEntry(t, tagURI, realID)),
						sanExtension(t, sanEntry(t, tagURI, smuggledID)),
					},
					URIs: parsedURIs(t, realID, smuggledID),
				}
			},
			expParsedURIs:  []string{realID, smuggledID},
			expErr:         true,
			expErrContains: "multiple san extensions",
		},
		"two SAN extensions should error, where only the last was parsed": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return &x509.CertificateRequest{
					Extensions: []pkix.Extension{
						sanExtension(t, sanEntry(t, tagURI, smuggledID)),
						sanExtension(t, sanEntry(t, tagURI, realID)),
					},
					URIs: parsedURIs(t, realID),
				}
			},
			expParsedURIs: []string{realID},
			expErr:        true,
		},
		"a URI in the SAN extension which is not in the parsed URIs should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return &x509.CertificateRequest{
					Extensions: []pkix.Extension{sanExtension(t, sanEntry(t, tagURI, realID), sanEntry(t, tagURI, smuggledID))},
					URIs:       parsedURIs(t, realID),
				}
			},
			expParsedURIs:  []string{realID},
			expErr:         true,
			expErrContains: "do not match parsed uri sans",
		},
		"a parsed URI which is not in the SAN extension should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return &x509.CertificateRequest{
					Extensions: []pkix.Extension{sanExtension(t, sanEntry(t, tagURI, realID))},
					URIs:       parsedURIs(t, realID, smuggledID),
				}
			},
			expParsedURIs:  []string{realID, smuggledID},
			expErr:         true,
			expErrContains: "do not match parsed uri sans",
		},
		"a different URI in the SAN extension than was parsed should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return &x509.CertificateRequest{
					Extensions: []pkix.Extension{sanExtension(t, sanEntry(t, tagURI, smuggledID))},
					URIs:       parsedURIs(t, realID),
				}
			},
			expParsedURIs:  []string{realID},
			expErr:         true,
			expErrContains: "do not match parsed uri sans",
		},
		"parsed URIs without a SAN extension should error": {
			csr: func(t *testing.T) *x509.CertificateRequest {
				return &x509.CertificateRequest{URIs: parsedURIs(t, realID)}
			},
			expParsedURIs:  []string{realID},
			expErr:         true,
			expErrContains: "do not match parsed uri sans",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			csr := test.csr(t)

			var gotParsedURIs []string
			for _, uri := range csr.URIs {
				gotParsedURIs = append(gotParsedURIs, uri.String())
			}
			if fmt.Sprint(gotParsedURIs) != fmt.Sprint(test.expParsedURIs) {
				t.Errorf("unexpected parsed URIs, exp=%q got=%q", test.expParsedURIs, gotParsedURIs)
			}

			err := ValidateCSRExtentions(csr)
			if (err != nil) != test.expErr {
				t.Errorf("unexpected error, exp=%t got=%v",
					test.expErr, err)
			}

			if err != nil && !strings.Contains(err.Error(), test.expErrContains) {
				t.Errorf("unexpected error, exp to contain=%q got=%v",
					test.expErrContains, err)
			}
		})
	}
}

func TestValidateExtendedKeyUsageExtension(t *testing.T) {
	type testcase struct {
		usages []x509.ExtKeyUsage
		expErr bool
	}

	var (
		tests []testcase
		// Generate powerset of both disallowed and allowed usages
		disallowedExtUsagesPowerset = powerset(disallowedX509ExtKeyUsages)
		allowedExtUsagesPowerset    = append(powerset(allowedX509ExtKeyUsages), nil)
	)

	// Expect all sets with any disallowed usages to always fail
	for _, disallowed := range disallowedExtUsagesPowerset {
		for _, allowed := range allowedExtUsagesPowerset {
			var extUsages []x509.ExtKeyUsage
			for _, usage := range append(disallowed, allowed...) {
				extUsages = append(extUsages, usage.(x509.ExtKeyUsage))
			}

			tests = append(tests, testcase{extUsages, true})
		}
	}

	for _, allowed := range allowedExtUsagesPowerset {
		var extUsages []x509.ExtKeyUsage
		for _, usage := range allowed {
			extUsages = append(extUsages, usage.(x509.ExtKeyUsage))
		}

		tests = append(tests, testcase{extUsages, true})
	}

	for _, test := range tests {
		t.Run(fmt.Sprintf("ext usages [%v] expErr=%t", test.usages, test.expErr), func(t *testing.T) {
			var ids []asn1.ObjectIdentifier
			for _, usage := range test.usages {
				id, ok := pkiutil.OIDFromExtKeyUsage(usage)
				if !ok {
					t.Fatalf("%v", usage)
				}

				ids = append(ids, id)
			}

			val, err := asn1.Marshal(ids)
			if err != nil {
				t.Fatal(err)
			}

			extension := pkix.Extension{
				Id:    oidExtensionKeyUsage,
				Value: val,
			}

			err = validateExtendedKeyUsageExtension(extension)
			if (err != nil) != test.expErr {
				t.Errorf("unexpected error, exp=%t got=%v (%v)", test.expErr, err, test.usages)
			}
		})
	}
}

func TestValidateKeyUsageExtension(t *testing.T) {
	type testcase struct {
		usage  x509.KeyUsage
		expErr bool
	}

	var (
		tests []testcase
		// Generate powerset of both disallowed and allowed usages
		disallowedUsagesPowerset = powerset(disallowedX509KeyUsages)
		allowedUsagesPowerset    = append(powerset(allowedX509KeyUsages), nil)
	)

	// Expect all sets with any disallowed usages to always fail
	for _, disallowed := range disallowedUsagesPowerset {
		for _, allowed := range allowedUsagesPowerset {
			var ku x509.KeyUsage
			for _, use := range append(disallowed, allowed...) {
				ku |= use.(x509.KeyUsage)
			}

			tests = append(tests, testcase{ku, true})
		}
	}

	// Expect all sets with only allowed or empty usages to always pass
	for _, allowed := range allowedUsagesPowerset {
		var ku x509.KeyUsage
		for _, use := range allowed {
			ku |= use.(x509.KeyUsage)
		}

		tests = append(tests, testcase{ku, false})
	}

	for _, test := range tests {
		t.Run(fmt.Sprintf("usage [%v] expErr=%t", test.usage, test.expErr), func(t *testing.T) {
			ext, err := buildASN1KeyUsageRequest(test.usage)
			if err != nil {
				t.Fatal(err)
			}

			err = validateKeyUsageExtension(ext.Value)
			if (err != nil) != test.expErr {
				t.Errorf("unexpected error, exp=%t got=%v (%v)", test.expErr, err, test.usage)
			}
		})
	}
}

// Adapted from https://github.com/mxschmitt/golang-combinations
func powerset(set []any) (subsets [][]any) {
	length := uint(len(set))

	// Go through all possible combinations of objects
	// from 1 (only first object in subset) to 2^length (all objects in subset)
	for subsetBits := 1; subsetBits < (1 << length); subsetBits++ {
		var subset []any

		for object := range length {
			// checks if object is contained in subset
			// by checking if bit 'object' is set in subsetBits
			if (subsetBits>>object)&1 == 1 {
				// add object to subset
				subset = append(subset, set[object])
			}
		}
		// add subset to subsets
		subsets = append(subsets, subset)
	}

	return subsets
}

// Copied from x509.go
func reverseBitsInAByte(in byte) byte {
	b1 := in>>4 | in<<4
	b2 := b1>>2&0x33 | b1<<2&0xcc
	b3 := b2>>1&0x55 | b2<<1&0xaa
	return b3
}

// Adapted from x509.go
func buildASN1KeyUsageRequest(usage x509.KeyUsage) (pkix.Extension, error) {
	OIDExtensionKeyUsage := pkix.Extension{
		Id: oidExtensionKeyUsage,
	}
	var a [2]byte
	a[0] = reverseBitsInAByte(byte(usage & 0xff))
	a[1] = reverseBitsInAByte(byte((usage >> 8) & 0xff))

	l := 1
	if a[1] != 0 {
		l = 2
	}

	bitString := a[:l]
	var err error
	OIDExtensionKeyUsage.Value, err = asn1.Marshal(asn1.BitString{Bytes: bitString, BitLength: asn1BitLength(bitString)})
	if err != nil {
		return pkix.Extension{}, err
	}

	return OIDExtensionKeyUsage, nil
}

// asn1BitLength returns the bit-length of bitString by considering the
// most-significant bit in a byte to be the "first" bit. This convention
// matches ASN.1, but differs from almost everything else.
func asn1BitLength(bitString []byte) int {
	bitLen := len(bitString) * 8

	for i := range bitString {
		b := bitString[len(bitString)-i-1]

		for bit := range uint(8) {
			if (b>>bit)&1 == 1 {
				return bitLen
			}
			bitLen--
		}
	}

	return 0
}
