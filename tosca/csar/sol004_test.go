package csar

import (
	"archive/zip"
	"bytes"
	contextpkg "context"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tliron/exturl"
)

// The digests of external artifacts are verified by fetching them (SOL004 clause 5.2)
func TestSOL004ExternalDigest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/good", "/bad":
			writer.Write([]byte("external\n"))
		default:
			http.NotFound(writer, request)
		}
	}))
	defer server.Close()

	digest := sha256.Sum256([]byte("external\n"))
	hash := hex.EncodeToString(digest[:])
	manifest := "metadata:\nvnf_product_name: Example\n\n"
	for _, source := range []struct{ path, hash string }{
		{"/good", hash},
		{"/bad", strings.Repeat("0", 64)},
		{"/missing", strings.Repeat("0", 64)},
	} {
		manifest += "Source: " + server.URL + source.path + "\nAlgorithm: SHA-256\nHash: " + source.hash + "\n\n"
	}

	path := filepath.Join(t.TempDir(), "external.csar")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	for name, content := range map[string]string{
		"TOSCA-Metadata/TOSCA.meta": "TOSCA-Meta-File-Version: 1.0\nCSAR-Version: 1.1\nCreated-By: Test\nEntry-Definitions: vnfd.yaml\nETSI-Entry-Manifest: vnfd.mf\n",
		"vnfd.yaml":                 "tosca_definitions_version: tosca_simple_yaml_1_3\n",
		"vnfd.mf":                   manifest,
	} {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		entry.Write([]byte(content))
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	file.Close()

	urlContext := exturl.NewContext()
	defer urlContext.Release()
	csarUrl := urlContext.NewFileURL(filepath.ToSlash(path))

	meta, err := ReadMetaFromURL(contextpkg.TODO(), csarUrl, "csar")
	if err != nil {
		t.Fatal(err)
	}

	check := SOL004Check{
		Meta:              meta,
		ExternalArtifacts: []string{server.URL + "/good", server.URL + "/bad", server.URL + "/missing"},
	}
	var messages []string
	for _, problem := range check.Check(contextpkg.TODO(), csarUrl, "csar") {
		messages = append(messages, problem.Message)
	}
	report := strings.Join(messages, "\n")

	if !strings.Contains(report, `"Hash" of external artifact "`+server.URL+`/bad" does not match its content`) {
		t.Errorf("expected digest mismatch of /bad, got:\n%s", report)
	}
	for _, path := range []string{"/good", "/missing"} {
		if strings.Contains(report, `external artifact "`+server.URL+path+`" does not match`) {
			t.Errorf("unexpected digest mismatch of %s, got:\n%s", path, report)
		}
	}
}

func TestContainsVersion(t *testing.T) {
	for text, expected := range map[string]bool{
		"1.0 (2020-08-01)":   true,
		"v1.0: first":        true,
		"Release1.0":         true,
		"version 1.0.":       true,
		"1.0.1 (2020-08-01)": false,
		"11.0":               false,
		"1.01":               false,
	} {
		if containsVersion([]byte(text), "1.0") != expected {
			t.Errorf("containsVersion(%q, \"1.0\") should be %t", text, expected)
		}
	}
}

func testSignedData(t *testing.T, signerFields ...asn1.RawValue) []byte {
	marshal := func(value any) asn1.RawValue {
		bytes, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: bytes}
	}
	sequence := func(class int, tag int, children ...asn1.RawValue) asn1.RawValue {
		var bytes []byte
		for _, child := range children {
			bytes = append(bytes, child.FullBytes...)
		}
		return marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: bytes})
	}
	signerInfo := sequence(asn1.ClassUniversal, asn1.TagSequence, signerFields...)
	signedData := sequence(asn1.ClassUniversal, asn1.TagSequence,
		marshal(1),
		sequence(asn1.ClassUniversal, asn1.TagSet),
		sequence(asn1.ClassUniversal, asn1.TagSequence, marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})),
		sequence(asn1.ClassUniversal, asn1.TagSet, signerInfo))
	return sequence(asn1.ClassUniversal, asn1.TagSequence,
		marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}),
		sequence(asn1.ClassContextSpecific, 0, signedData)).FullBytes
}

func testSignerInfoFields(t *testing.T) (asn1.RawValue, asn1.RawValue, asn1.RawValue, asn1.RawValue, asn1.RawValue) {
	marshal := func(value any) asn1.RawValue {
		bytes, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: bytes}
	}
	algorithm := func(oid asn1.ObjectIdentifier) asn1.RawValue {
		return marshal(struct{ Algorithm asn1.ObjectIdentifier }{oid})
	}
	version := marshal(1)
	sid := marshal(struct{ Serial int }{1})
	digestAlgorithm := algorithm(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1})
	signatureAlgorithm := algorithm(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1})
	signature := marshal([]byte("signature"))
	return version, sid, digestAlgorithm, signatureAlgorithm, signature
}

// SignerInfo is validated structurally (IETF RFC 5652 clause 5.3)
func TestParseSignedDataSignerInfo(t *testing.T) {
	version, sid, digestAlgorithm, signatureAlgorithm, signature := testSignerInfoFields(t)

	if _, err := parseSignedData(testSignedData(t, version, sid, digestAlgorithm, signatureAlgorithm, signature)); err != nil {
		t.Errorf("valid SignerInfo: %s", err.Error())
	}
	if _, err := parseSignedData(testSignedData(t, version, sid, signatureAlgorithm, signature)); err == nil {
		t.Errorf("SignerInfo without digestAlgorithm should be rejected")
	}
	if _, err := parseSignedData(testSignedData(t, signature)); err == nil {
		t.Errorf("SignerInfo with only an OCTET STRING should be rejected")
	}
}

// BER allows leading zero octets in long-form lengths (ITU-T X.690 clause 8.1.3.5)
func TestParseSignedDataLongFormLength(t *testing.T) {
	version, sid, digestAlgorithm, signatureAlgorithm, signature := testSignerInfoFields(t)
	der := testSignedData(t, version, sid, digestAlgorithm, signatureAlgorithm, signature)

	// Re-encode the outer length with 8 length octets
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		t.Fatal(err)
	}
	length := len(outer.Bytes)
	ber := []byte{0x30, 0x88, 0, 0, 0, 0, 0, 0, byte(length >> 8), byte(length)}
	ber = append(ber, outer.Bytes...)

	if _, err := parseSignedData(ber); err != nil {
		t.Errorf("long-form length with leading zero octets: %s", err.Error())
	}
	ber[2] = 1
	if _, err := parseSignedData(ber); err == nil {
		t.Errorf("length exceeding the data should be rejected")
	}
}

// A VNF package zip file fetched by URL is detected (nested zip URLs of a downloaded archive must
// not deadlock), with the CSAR in a folder of the zip file (SOL004 clause 5.2)
func TestDetectSignedPackageRemote(t *testing.T) {
	root := filepath.Join("..", "..", "examples", "1.3", "csar", "sol004-signed")
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	if err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if (err != nil) || info.IsDir() {
			return err
		}
		name, _ := filepath.Rel(root, path)
		entry, err := writer.Create(filepath.ToSlash(name))
		if err != nil {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		_, err = entry.Write(content)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Write(buffer.Bytes())
	}))
	defer server.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)

		urlContext := exturl.NewContext()
		defer urlContext.Release()
		url, err := urlContext.NewURL(server.URL + "/package.zip")
		if err != nil {
			t.Error(err)
			return
		}

		signed := DetectSignedPackage(contextpkg.TODO(), url, "zip")
		if signed == nil {
			t.Error("VNF package zip file not detected")
			return
		}
		if signed.Name != "package/vnfd.csar" {
			t.Errorf("unexpected CSAR: %q", signed.Name)
		}
		if problems := signed.Check(contextpkg.TODO()); len(problems) > 0 {
			t.Errorf("unexpected problems: %v", problems)
		}
		if reader, err := exturl.NewZipURL("vnfd.yaml", signed.CSARURL).Open(contextpkg.TODO()); err != nil {
			t.Errorf("CSAR in the VNF package zip file: %s", err.Error())
		} else {
			reader.Close()
		}
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("deadlock")
	}
}
