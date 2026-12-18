// Package explain identifies the rule behind a reported problem and describes it: what the
// specification requires and how to fix it.
package explain

import (
	"regexp"
	"strings"
)

//
// Rule
//

type Rule struct {
	ID          string `json:"id" yaml:"id"`
	Title       string `json:"title" yaml:"title"`
	Spec        string `json:"spec" yaml:"spec"`
	Description string `json:"description" yaml:"description"`
	Fix         string `json:"fix" yaml:"fix"`

	patterns []*regexp.Regexp
}

func (self *Rule) matches(message string) bool {
	for _, pattern := range self.patterns {
		if pattern.MatchString(message) {
			return true
		}
	}
	return false
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// Returns the rule of a problem message, or nil if it is not known
func Match(message string) *Rule {
	message = ansi.ReplaceAllString(message, "")
	for _, rule := range Rules {
		if rule.matches(message) {
			return rule
		}
	}
	return nil
}

// Returns the rule with the ID (case-insensitive), or nil if there is none
func Get(id string) *Rule {
	for _, rule := range Rules {
		if strings.EqualFold(rule.ID, id) {
			return rule
		}
	}
	return nil
}

func rule(id string, title string, spec string, description string, fix string, patterns ...string) *Rule {
	rule := Rule{ID: id, Title: title, Spec: spec, Description: description, Fix: fix}
	for _, pattern := range patterns {
		rule.patterns = append(rule.patterns, regexp.MustCompile(pattern))
	}
	return &rule
}

// The first matching rule applies, so more specific rules come first
var Rules = []*Rule{
	// TOSCA CSAR

	rule("TOSCA-META-VERSION",
		"TOSCA.meta version is malformed or unsupported",
		"TOSCA-Simple-Profile-YAML-v1.3 clause 6.2, ETSI GS NFV-SOL 004 clauses 4.1.2.1 and 4.2",
		"TOSCA.meta uses the name: value syntax of TOSCA 1.0, not YAML, so quotes are part of the value. "+
			"TOSCA-Meta-File-Version and CSAR-Version must be plain version numbers (digit.digit), and CSAR-Version "+
			"is 1.1. TOSCA 1.3 requires TOSCA-Meta-File-Version 1.1; a VNF package conforms to the CSAR format of "+
			"TOSCA 1.1 (SOL004 clause 4.2), so it may also use 1.0 (as in the examples of SOL004 clause 4.1.2.1).",
		"Write the versions without quotes: \"TOSCA-Meta-File-Version: 1.1\" (or 1.0 in a VNF package) and \"CSAR-Version: 1.1\".",
		`^malformed version in TOSCA\.meta`, `^unsupported "(TOSCA-Meta-File-Version|CSAR-Version)" in TOSCA\.meta`,
		`^"TOSCA-Meta-File-Version" in TOSCA\.meta is `),
	rule("TOSCA-META-SYNTAX",
		"TOSCA.meta line is malformed",
		"TOSCA-Simple-Profile-YAML-v1.3 clause 6.2 (syntax of TOSCA-v1.0 clause 16.2)",
		"Each line of TOSCA.meta is a name: value pair: the name (without a colon), a colon, a blank and the "+
			"value. A value may continue on the next lines, each starting with a space, and blocks are separated "+
			"by an empty line. A list of file names (Other-Definitions) is separated by single spaces, with names "+
			"that contain spaces in double quotes.",
		"Write the line as \"<name>: <value>\", indent continuation lines with a space, and quote file names that contain spaces.",
		`^malformed line \d+ in TOSCA\.meta`, `^malformed string list`),
	rule("SOL004-LICENSES",
		"Licensing information is missing",
		"ETSI GS NFV-SOL 004 clauses 4.1.2.3 and 4.3.5",
		"A VNF package shall contain license information with a single license term for the whole VNF (it may "+
			"also have license terms for artifacts whose license differs). With TOSCA-Metadata, the ETSI-Entry-Licenses "+
			"keyname in TOSCA.meta block_0 names the directory of the license files; without, it is the Licenses "+
			"directory at the root of the archive.",
		"Add the license files, e.g. Files/Licenses/LICENSE.txt, and \"ETSI-Entry-Licenses: Files/Licenses\" to TOSCA.meta.",
		`does not contain required "(ETSI-Entry-Licenses|Entry-Licenses)"`, `^licensing information directory not found`,
		`does not contain license information`),
	rule("TOSCA-META-ENTRY",
		"TOSCA.meta entry is missing, conflicting or misplaced",
		"TOSCA-Simple-Profile-YAML-v1.3 clause 6.2, ETSI GS NFV-SOL 004 clause 4.1.2.3",
		"TOSCA.meta block_0 shall contain TOSCA-Meta-File-Version, CSAR-Version, Created-By and Entry-Definitions; "+
			"a VNF package also needs the ETSI-Entry-Manifest and ETSI-Entry-Change-Log keynames in block_0 (the "+
			"deprecated Entry-* keynames may be used too, but must point to the same files). The files of Name: "+
			"blocks shall be in the archive.",
		"Add the missing keyname to block_0 of TOSCA.meta, or fix the path it points to.",
		`^TOSCA\.meta does not contain required`, `do not point to the same value`, `is not located in block_0 of TOSCA\.meta`,
		`^TOSCA\.meta block declares a file that is not in the archive`, `^"[^"]+" (directory|file) not found in archive`,
		`^"[^"]+" is a (directory instead of a file|file instead of a directory)`),
	rule("SOL004-STRUCTURE",
		"VNF package structure is invalid",
		"ETSI GS NFV-SOL 004 clauses 4.1 and 4.3.2 to 4.3.5",
		"A VNF package is a zip archive with either a TOSCA-Metadata directory or a single YAML file at its root. "+
			"Without TOSCA-Metadata, the main YAML file has template_name, template_author and template_version: "+
			"1.1 metadata, and the root has the manifest <main YAML base name>.mf, the change log ChangeLog.txt and "+
			"the Licenses directory.",
		"Fix the archive layout as described.",
		`^VNF package is not a zip archive`, `^VNF package has neither a TOSCA-Metadata`, `^main TOSCA definitions YAML file`,
		`^(change history file|manifest file) not found at the root of the archive`),
	rule("TOSCA-VALUE-TYPE",
		"Value has the wrong type",
		"TOSCA-Simple-Profile-YAML-v1.3 clause 3 (grammar of the keyname)",
		"The value of a keyname is not of the type its grammar requires. A keyname without a value is YAML null, "+
			"not an empty map or list.",
		"Give the keyname a value of the required type, e.g. \"operations: {}\" instead of \"operations:\", or remove it.",
		`^"[^"]*" instead of `, ` is "[^"]*" instead of `),
	rule("TOSCA-ARTIFACT-PATH",
		"Artifact file is not found relative to the declaring file",
		"TOSCA-Simple-Profile-YAML-v1.3 clauses 3.6.7 and 3.6.17.3",
		"A relative artifact file path is resolved relative to the file that declares the artifact, not to the "+
			"root of the CSAR.",
		"Write the path relative to the declaring file, e.g. \"../Files/images/image.tar\" from Definitions/.",
		`^artifact file not found relative to the declaring file`),
	rule("TOSCA-TRIGGER-EVENT",
		"Policy trigger event is not a notification of its targets",
		"TOSCA-Simple-Profile-YAML-v1.3 clause 3.6.22.3",
		"The event of a policy trigger is \"the name of an event associated with an interface notification on the "+
			"identified resource\": a notification of an interface of the policy targets (or of a node of the "+
			"topology when there are no targets).",
		"Name a notification that exists, as <notification>, <interface name>.<notification> or <interface type>.<notification>, "+
			"and make sure the interface type defines it.",
		`^unknown notification reference in policy`),
	rule("TOSCA-TRIGGER-OPERATION",
		"Policy trigger calls an unknown operation",
		"TOSCA-Simple-Profile-YAML-v1.3 clauses 3.6.23.3 and 7.3",
		"A call_operation activity names an <interface>.<operation> that shall exist on every target of the policy "+
			"(or on a node of the topology when there are no targets).",
		"Fix the interface or operation name, or add the operation to the interface.",
		`^unknown operation reference in (policy|node template) `),
	rule("TOSCA-REQUIRED-VALUE",
		"Required value is not assigned",
		"TOSCA-Simple-Profile-YAML-v1.3 clauses 3.6.10 and 3.6.12",
		"A required property, attribute or input has no value and no default value.",
		"Assign the value in the template, or give the definition a default value.",
		`^unassigned required `),
	rule("TOSCA-CONSTRAINT",
		"Value violates a constraint",
		"TOSCA-Simple-Profile-YAML-v1.3 clause 3.6.3",
		"A value does not satisfy a constraint of its definition or data type.",
		"Change the value, or the constraint if the value is right.",
		`in call to tosca\.validation\.`, `call to tosca\.validation\.[^ ]+ failed`,
		`^malformed (equal|greater_than|greater_or_equal|less_than|less_or_equal|in_range|valid_values|length|min_length|max_length|pattern|schema|validation clause)\b`),
	rule("TOSCA-FUNCTION",
		"Function call fails",
		"TOSCA-Simple-Profile-YAML-v1.3 clause 4",
		"A function (e.g. get_input, get_property, get_attribute, get_operation_output, get_artifact, concat, token) "+
			"refers to an input, entity, property, attribute or artifact that does not exist, or has wrong "+
			"arguments, so its value cannot be evaluated.",
		"Fix the arguments so that they name what exists, e.g. an artifact declared in the node template for get_artifact.",
		`call to tosca\.function\.`),
	rule("TOSCA-TYPE-COMPATIBILITY",
		"Type or target is not compatible with its definition",
		"TOSCA-Simple-Profile-YAML-v1.3 clauses 3.6.7, 3.7.1, 3.7.4 and 3.8.6",
		"A type shall be derived from the type its definition or parent definition requires (e.g. the type of an "+
			"artifact from an artifact type, a refined requirement or interface from the parent's type), a policy "+
			"target shall be a node template or group of the targets of the policy type, and the file of an "+
			"artifact shall have one of the file_ext of its artifact type.",
		"Use a compatible type, target or file extension.",
		` cannot be [a-z ]+ of `, `^type "[^"]+" must be derived from`, `^extension "[^"]*" is not `),
	rule("TOSCA-DERIVATION",
		"Type derivation or refinement is invalid",
		"TOSCA-Simple-Profile-YAML-v1.3 clauses 3.6.10 and 3.7.1",
		"A type shall not derive from itself (directly or indirectly) or from a type that cannot be completed, and "+
			"a refined definition shall not change what the parent definition fixes.",
		"Fix derived_from, or keep the refined values compatible with the parent definition.",
		`^inheritance loop by deriving from`, `^deriving from incomplete type`, `^cannot refine `),
	rule("TOSCA-IMPORT",
		"File cannot be read or imported",
		"TOSCA-Simple-Profile-YAML-v1.3 clauses 3.6.6, 3.6.8 and 6.2",
		"The Entry-Definitions file of TOSCA.meta and every import (directly or through a repository) shall exist "+
			"in the archive or at its URL, shall be a compatible TOSCA file, and imports shall not form a loop.",
		"Fix the path (an import is relative to the importing file, Entry-Definitions to the root of the CSAR) "+
			"or add the missing file.",
		`^path "[^"]+" not found in archive`, `^incompatible import `, `^endless loop caused by importing `,
		`^inaccessible repository `),
	rule("TOSCA-NAME",
		"Name is invalid or ambiguous",
		"TOSCA-Simple-Profile-YAML-v1.3 clauses 3.1 and 3.2",
		"A name shall be unique in its namespace, so that a reference to it resolves to exactly one entity.",
		"Rename one of the entities, or use the namespace prefix of the import to tell them apart.",
		`^invalid [a-z ]+ name "`, `^ambiguous `),
	rule("TOSCA-UNKNOWN-REFERENCE",
		"Reference to an unknown name",
		"TOSCA-Simple-Profile-YAML-v1.3 clause 3",
		"A name refers to a type, template or definition that is not declared or imported.",
		"Fix the name, or declare or import what it refers to.",
		`^reference to unknown `, `^unknown [a-z ]+: `, `^unknown [a-z ]+ reference in `, `^undeclared `, `^unknown data type `),
	rule("TOSCA-KEYNAME",
		"Keyname is missing or not supported",
		"TOSCA-Simple-Profile-YAML-v1.3 clause 3",
		"A required keyname is missing, or a keyname is not part of the grammar of its entity.",
		"Add the required keyname, or fix or remove the unsupported one.",
		`^missing required keyname`, `^unsupported keyname`, `^unsupported value for keyname`),
	rule("TOSCA-ENTRY-SCHEMA",
		"List or map definition without entry schema",
		"TOSCA 2.0 (optional in TOSCA-Simple-Profile-YAML-v1.3 clause 3.6.10)",
		"TOSCA 2.0 requires an entry_schema for list and map definitions.",
		"Add an entry_schema.",
		`^missing entry schema for `),

	// ETSI GS NFV-SOL 001

	rule("SOL001-VNF-TYPE",
		"VNF node type does not indicate the VNF properties",
		"ETSI GS NFV-SOL 001 clauses 6.8.1.8 and 6.11",
		"The VNF node template shall be of a VNF specific node type derived from tosca.nodes.nfv.VNF. That type "+
			"shall indicate the values of descriptor_id, descriptor_version, provider, product_name, "+
			"software_version, vnfm_info, flavour_id and flavour_description as constraints and as default values "+
			"(b), and the default value of flavour_description shall be an empty string (c).",
		"In the VNF specific node type, give each of these properties a constraint (e.g. \"constraints: [ valid_values: [ <value> ] ]\", "+
			"for vnfm_info in its entry_schema) and \"default: <value>\"; for flavour_description use '' for both.",
		`^VNF specific node type `, `^default value of property "flavour_description"`, `^VNF node template is of type `),
	rule("SOL001-SINGLE-FLAVOUR",
		"Single deployment flavour VNFD is incomplete",
		"ETSI GS NFV-SOL 001 clause 6.11.3",
		"In the single deployment flavour design (no Other-Definitions in TOSCA.meta), the VNFD shall have "+
			"substitution_mappings with the VNF specific node type, and node templates that describe the internal "+
			"topology of the VNF (e.g. VDUs, connection points, virtual links).",
		"Add \"substitution_mappings: { node_type: <VNF specific node type> }\" to the topology_template and node "+
			"templates for the internal topology, e.g. of types tosca.nodes.nfv.Vdu.Compute, Vdu.VirtualBlockStorage, "+
			"VduCp and VnfVirtualLink.",
		`single deployment flavour design`, `^"substitution_mappings" do not indicate the VNF specific node type`),
	rule("SOL001-SWIMAGE-CHECKSUM",
		"Software image checksum is wrong",
		"ETSI GS NFV-SOL 001, tosca.datatypes.nfv.ChecksumData",
		"The checksum property of a tosca.artifacts.nfv.SwImage artifact shall be the hash of the image file.",
		"Recompute the hash of the image and update the checksum.",
		`of software image artifact `),

	// ETSI GS NFV-SOL 004

	rule("SOL004-CHANGE-LOG",
		"Change log is missing or incomplete",
		"ETSI GS NFV-SOL 004 clause 4.3.3",
		"The change history file describes the changes of each VNF package version, so it shall have an entry for "+
			"the vnf_package_version of the manifest.",
		"Add an entry for the package version to the change log.",
		`^change history file `),
	rule("SOL004-NON-MANO",
		"Non-MANO artifact set is invalid",
		"ETSI GS NFV-SOL 004 clause 4.3.7",
		"Non-MANO artifact sets are declared at the end of the manifest under an identifier (e.g. onap_ves_events "+
			"or prv.<provider>.<set>); their files are listed in the manifest, are not at the root of the archive, "+
			"and share a common directory.",
		"Fix the non_mano_artifact_sets section of the manifest or the location of the files.",
		`non-MANO artifact`, `^"non_mano_artifact_sets" declared more than once`),
	rule("SOL004-MANIFEST-METADATA",
		"Manifest metadata is missing or malformed",
		"ETSI GS NFV-SOL 004 clause 4.3.2, table 4.3.2-1",
		"The manifest starts with the metadata of table 4.3.2-1: vnfd_id, vnf_provider_id, vnf_product_name, "+
			"vnf_release_date_time (RFC 3339), vnf_software_version, vnf_package_version, "+
			"compatible_specification_versions and vnfm_info, each once, with the same values as the VNFD. Without "+
			"compatible_specification_versions, the package is assumed to conform to a version prior to 2.7.1, "+
			"which only requires vnf_provider_id, vnf_product_name, vnf_release_date_time and vnf_package_version "+
			"(note 4).",
		"Fix the metadata section of the manifest.",
		`^manifest metadata `, `^manifest "[^"]+" (is not identical to the VNFD|is empty|entry is not formatted|is not formatted according to)`),
	rule("SOL004-MANIFEST-LISTING",
		"Manifest does not list the package files correctly",
		"ETSI GS NFV-SOL 004 clause 4.3.2",
		"The manifest lists every file contained in or referenced from the package once, in a Source block, and "+
			"every Source exists. Listing the manifest itself is optional.",
		"Regenerate the manifest from the package content.",
		`^manifest does not list file`, `^manifest "Source" not found`, `^manifest lists "[^"]+" more than once`,
		`^malformed line in manifest`),
	rule("SOL004-MANIFEST-DIGEST",
		"Manifest digest is missing or wrong",
		"ETSI GS NFV-SOL 004 clauses 4.3.2, 5.2 and 5.3",
		"In security option 1, and in any package that refers to external files, each Source block has the Hash "+
			"of the file, which shall match its content. The algorithm (SHA-256 or SHA-512) is given as Algorithm, "+
			"or indicated in the Hash attribute.",
		"Recompute the digests when building the package.",
		`^manifest "(Algorithm|Hash)"`, `^manifest block of .* does not contain "(Algorithm|Hash)"`,
		`^manifest does not contain digests`, `^manifest "(Algorithm|Hash)" is included more than once in the block`,
		`^manifest "(Algorithm|Hash)" is not in a block that starts with "Source"`),
	rule("SOL004-MANIFEST-SIGNATURE",
		"Manifest is not signed or the signature is malformed",
		"ETSI GS NFV-SOL 004 clauses 5.1 and 5.3",
		"The manifest shall be signed in both security options: a CMS (PKCS#7) SignedData signature, encoded "+
			"according to RFC 7468, at the end of the manifest file.",
		"Sign the manifest, e.g. \"openssl cms -sign -binary -in <mf> -signer <cert> -inkey <key> -outform PEM\", and "+
			"append the signature to it.",
		`^manifest is not signed`, `^manifest signature`, `^content after the manifest signature`),
	rule("SOL004-OPTION-2",
		"Signed CSAR (security option 2) is incomplete",
		"ETSI GS NFV-SOL 004 clause 5.1",
		"In security option 2 the CSAR is delivered in a zip file with its CMS signature as a sibling file, and "+
			"with its certificate either in a sibling certificate file or in the signature. The package does not "+
			"refer to external files.",
		"Add the signature of the CSAR to the zip file, with the certificate in it or in a certificate file, or "+
			"include the external files.",
		`^VNF package zip file `, `^the complete CSAR is signed`, `^signature file of the CSAR `),
	rule("SOL004-CERTIFICATE",
		"X.509 certificate is missing",
		"ETSI GS NFV-SOL 004 clauses 4.3.6 and 5.2",
		"The package shall include the X.509 certificate of the signing key, either in a certificate file "+
			"(ETSI-Entry-Certificate, or <name>.cert at the root) or in the CMS signature of the manifest.",
		"Include the certificate in the manifest signature (the openssl cms default) or add a certificate file.",
		`^package does not include an X\.509 certificate`, `^certificate file does not contain an X\.509 certificate`,
		`the certificate is not included in the signature file`),
	rule("SOL004-ARTIFACT-SIGNATURE",
		"Artifact is not signed individually",
		"ETSI GS NFV-SOL 004 clause 5.4, table 5.2-1, Annex A",
		"The VNF provider shall digitally sign all artifacts individually, in both security options: every file of "+
			"the package except the manifest, signatures and certificates (TOSCA.meta, the VNFD and other "+
			"definitions, the change log, licenses, tests, scripts, images). The signature is a sibling file "+
			"<file>.sig.<ext> (or <name>.sig.<ext>, one naming scheme only) with the certificate in it, in a "+
			"sibling .cert file, or in the package certificate.",
		"Sign every file, e.g. \"openssl cms -sign -binary -in <file> -signer <cert> -inkey <key> -outform PEM -out <file>.sig.cms\".",
		`^artifact is not signed`, `naming scheme is used`, `^no X\.509 certificate for (external )?artifact`,
		`^signature file is not a CMS or PKCS#7 signature`, `^manifest "(Signature|Certificate)" not found in archive`,
		`^manifest block of external artifact .* does not contain "Signature"`,
		`^manifest "(Signature|Certificate)" (is included more than once in the block|is not in a block that starts with "Source")`),

	// General, after the specific rules

	rule("TOSCA-VALUE-INVALID",
		"Value is malformed or invalid",
		"TOSCA-Simple-Profile-YAML-v1.3 clauses 3.2 and 3.3 (types and their formats)",
		"A value does not have the format of its type (e.g. a version, timestamp, range, scalar-unit or list of "+
			"a fixed length), or is not allowed where it is.",
		"Write the value in the format of its type.",
		`^(invalid|malformed) `, `^wrong format, must be `, ` does not have \d+ elements$`,
		`, must be >= \d+ and <= \d+$`, `^duplicate map key`, `^primitive type cannot have properties`),
	rule("PUCCINI-EXTENSION",
		"Puccini extension is misused",
		"Puccini TOSCA extensions (not part of TOSCA)",
		"The template uses a Puccini extension (puccini.* metadata, types or copy) in a way it does not support.",
		"Fix or remove the Puccini specific metadata or keyname.",
		`^reserved for use by Puccini`, `^unsupported puccini\.type`, `^endless loop caused by copying `),
}
