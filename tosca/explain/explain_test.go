package explain

import (
	"testing"
)

func TestMatch(t *testing.T) {
	for message, id := range map[string]string{
		// Styled messages
		"\x1b[33m\"null\"\x1b[0m instead of \x1b[33m\"map\"\x1b[0m": "TOSCA-VALUE-TYPE",
		// More specific rules take precedence
		`TOSCA.meta does not contain required "ETSI-Entry-Licenses" (ETSI GS NFV-SOL 004 clause 4.1.2.3)`:                                             "SOL004-LICENSES",
		`TOSCA.meta does not contain required "Created-By"`:                                                                                           "TOSCA-META-ENTRY",
		`"checksum" of software image artifact "vnf.image" does not match its content`:                                                                "SOL001-SWIMAGE-CHECKSUM",
		`manifest "Hash" of "Files/image.tar" does not match its content`:                                                                             "SOL004-MANIFEST-DIGEST",
		`manifest block of external artifact "http://x/y" does not contain "Signature"`:                                                               "SOL004-ARTIFACT-SIGNATURE",
		`manifest "Signature" is included more than once in the block of "a"`:                                                                         "SOL004-ARTIFACT-SIGNATURE",
		`VNF package zip file does not contain the certificate file of the CSAR: "a.cert", and the certificate is not included in the signature file`: "SOL004-OPTION-2",
		`unknown interface reference in node template "n": Missing`:                                                                                   "TOSCA-UNKNOWN-REFERENCE",
		`malformed version in TOSCA.meta: '1.0'`:                                                                                                      "TOSCA-META-VERSION",
		`malformed valid_values, not a list: a`:                                                                                                       "TOSCA-CONSTRAINT",
		`malformed non-MANO artifact set identifier: "ONAP.Events"`:                                                                                   "SOL004-NON-MANO",
		`malformed timestamp: x`:                               "TOSCA-VALUE-INVALID",
		`unknown notification reference in policy type "x": y`: "TOSCA-TRIGGER-EVENT",
		`unknown node template: x`:                             "TOSCA-UNKNOWN-REFERENCE",
		`invalid node type name "x"`:                           "TOSCA-NAME",
		`a.b: call to tosca.validation.length("a",true) failed because length operand is not a non-negative integer`: "TOSCA-CONSTRAINT",
		`a.b: call to tosca.function.get_artifact("SELF","x") failed because artifact "x" not found in "y"`:          "TOSCA-FUNCTION",
	} {
		if rule := Match(message); rule == nil {
			t.Errorf("no rule for %q, expected %s", message, id)
		} else if rule.ID != id {
			t.Errorf("rule %s for %q, expected %s", rule.ID, message, id)
		}
	}

	if rule := Match("something else entirely"); rule != nil {
		t.Errorf("unexpected rule %s", rule.ID)
	}
}

func TestGet(t *testing.T) {
	if rule := Get("sol004-licenses"); (rule == nil) || (rule.ID != "SOL004-LICENSES") {
		t.Errorf("expected SOL004-LICENSES, got %v", rule)
	}
}
