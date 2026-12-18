package csar

import (
	"strings"
	"testing"
)

func TestReadMetaSyntax(t *testing.T) {
	// Only the name must not contain a colon (TOSCA-v1.0 clause 16.2)
	meta, err := ReadMeta(strings.NewReader("TOSCA-Meta-File-Version: 1.1\nCSAR-Version: 1.1\nCreated-By: Acme: NFV team\nEntry-Definitions: main.yaml\n"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if meta.CreatedBy != "Acme: NFV team" {
		t.Errorf("unexpected Created-By: %q", meta.CreatedBy)
	}

	for _, line := range []string{"Created-By:Acme", "Created:By: Acme", ": Acme"} {
		_, err := ReadMeta(strings.NewReader("TOSCA-Meta-File-Version: 1.1\nCSAR-Version: 1.1\nEntry-Definitions: main.yaml\n" + line + "\n"))
		if (err == nil) || !strings.Contains(err.Error(), "malformed line 4 in TOSCA.meta: "+line) {
			t.Errorf("expected malformed line for %q, got: %v", line, err)
		}
	}
}

func TestMetaCheckVersion(t *testing.T) {
	for _, test := range []struct {
		version      Version
		toscaVersion string
		vnfPackage   bool
		problem      bool
	}{
		{Version{1, 1}, "tosca_simple_yaml_1_3", false, false},
		{Version{1, 0}, "tosca_simple_yaml_1_3", false, true},
		{Version{1, 0}, "tosca_simple_yaml_1_3", true, false},
		{Version{1, 0}, "tosca_simple_yaml_1_2", false, false},
	} {
		meta := Meta{Version: &test.version}
		if err := meta.CheckVersion(test.toscaVersion, test.vnfPackage); (err != nil) != test.problem {
			t.Errorf("%s with %s (VNF package %t): unexpected result: %v", test.version.String(), test.toscaVersion, test.vnfPackage, err)
		}
	}
}
