package main

import (
	"archive/zip"
	contextpkg "context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tliron/exturl"
	cloutpkg "github.com/tliron/go-puccini/clout"
	"github.com/tliron/go-puccini/clout/js"
	"github.com/tliron/go-puccini/normal"
	csarpkg "github.com/tliron/go-puccini/tosca/csar"
	"github.com/tliron/go-puccini/tosca/explain"
	"github.com/tliron/go-puccini/tosca/parser"

	_ "github.com/tliron/commonlog/simple"
)

func TestParse(t *testing.T) {
	context := NewContext(t)
	defer context.urlContext.Release()

	context.compileAll()
}

func BenchmarkParse(b *testing.B) {
	context := NewContext(b)
	defer context.urlContext.Release()

	for i := 0; i < b.N; i++ {
		context.compileAll()
	}
}

// TestHighConcurrency runs the same test 100 times in parallel to detect race conditions
// This test specifically targets URL resolution issues that occur under high concurrency
func TestHighConcurrency(t *testing.T) {
	const numConcurrent = 100

	// Test a representative sample of files that import remote profiles
	testFiles := []struct {
		url    string
		inputs map[string]any
	}{
		{"2.0/unicode.yaml", nil},
		{"2.0/descriptions.yaml", nil},
		{"2.0/functions.yaml", nil},
		{"2.0/inputs-and-outputs.yaml", map[string]any{"ram": "1 GiB"}},
	}

	for _, tf := range testFiles {
		tf := tf // capture range variable
		t.Run(tf.url, func(t *testing.T) {
			// Run the same file 100 times in parallel
			for i := 0; i < numConcurrent; i++ {
				i := i // capture loop variable
				t.Run(fmt.Sprintf("run-%d", i), func(t *testing.T) {
					t.Parallel()
					context := NewContext(t)
					defer context.urlContext.Release()
					context.compile_(t, tf.url, tf.inputs)
				})
			}
		})
	}
}

func TestJavaScriptErrors(t *testing.T) {
	context := NewContext(t)
	defer context.urlContext.Release()

	context.compileFailure("javascript/err-infinite-loop.yaml", nil)
	context.compileFailure("javascript/err-infinite-loop-v2.yaml", nil)
}

// Spec conformance examples must compile and coerce with no problems
func TestSpec(t *testing.T) {
	context := NewContext(t)
	defer context.urlContext.Release()

	for _, name := range []string{"artifacts", "constraints", "entry-schema", "normative-types", "operation-inputs", "policy-triggers"} {
		context.compileProblems(context.exampleURL("1.3/spec/" + name + ".yaml"))
	}
}

// Each invalid example must report all of its expected problems
func TestInvalid(t *testing.T) {
	context := NewContext(t)
	defer context.urlContext.Release()

	context.compileProblems(context.exampleURL("1.3/invalid/constraints.yaml"),
		`equal("b","a")`,
		`greater_than(1,1)`,
		`greater_or_equal(0,1)`,
		`less_than(5,5)`,
		`less_or_equal(6,5)`,
		`in_range(6,1,5)`,
		`properties["in_range_scalar"]: returned false in call to tosca.validation.in_range(`,
		`valid_values("c","a","b")`,
		`valid_values("b","a")`,
		`valid_values(3,1,2)`,
		`length("abc",2)`,
		`length(["a"],2)`,
		`length({"k1":"a","k2":"b"},1)`,
		`min_length("a",2)`,
		`max_length({"k1":"a","k2":"b"},1)`,
		`pattern("ba","a.")`,
		`properties["combined"]: returned false`,
		`valid_values("z","x","y")`,
		`valid_values("k3","k1","k2")`,
		`length("SWE",2)`,
		`length({"length":1,"other":99},1)`,
		`length("😀",2)`,
		`length(7,1)`,
		`length("a",true) failed because length operand is not a non-negative integer`,
		`min_length("a",true) failed because length operand is not a non-negative integer`)
	context.compileProblems(context.exampleURL("1.3/invalid/constraint-operands.yaml"),
		`data_types["Code"].constraints[0].valid_values: malformed valid_values, not a list`,
		`properties["property"].constraints[0].valid_values: malformed valid_values, not a list`,
		`properties["entries"].entry_schema.constraints[0].valid_values: malformed valid_values, not a list`,
		`node_filter.properties{0}.valid_values: malformed valid_values, not a list`,
		`inputs["input"].constraints[0].valid_values: malformed valid_values, not a list`)
	context.compileProblems(context.exampleURL("2.0/invalid/valid-values.yaml"),
		`returned false in call to tosca.validation.valid_values("a","a")`)
	context.compileProblems(context.exampleURL("2.0/invalid/operation-inputs.yaml"),
		`operations["scale"].inputs["aspect"]: unassigned required input`)
	context.compileProblems(context.exampleURL("1.3/invalid/key-schema.yaml"),
		`properties["keys_only"]: returned false in call to tosca.validation.valid_values("k3","k1","k2")`)
	context.compileProblems(context.exampleURL("1.3/invalid/key-schema-default.yaml"),
		`properties["default_keys"]["1"]: "integer" instead of "string"`)
	context.compileProblems(context.exampleURL("2.0/invalid/entry-schema.yaml"),
		`properties["list_without_schema"]: missing entry schema for list definition`,
		`properties["map_without_schema"]: missing entry schema for map definition`,
		`properties["list_of_maps_without_schema"].entry_schema: missing entry schema for map definition`)
	context.compileProblems(context.exampleURL("1.3/invalid/artifacts.yaml"),
		`artifacts["image"]: "tosca::File" cannot be type of artifact`)
	context.compileProblems(context.exampleURL("1.3/invalid/artifacts-inherited.yaml"),
		`artifacts["missing_property"].properties["checksum"]: unassigned required property`,
		`artifacts["wrong_property"].properties["size"]: "string" instead of "integer"`,
		`artifacts["wrong_extension"].file: extension "tgz" is not "tar"`)
	context.compileProblems(context.exampleURL("1.3/invalid/artifact-path.yaml"),
		`artifacts["conf"]: artifact file not found relative to the declaring file: definitions/files/root-relative.conf`)
	context.compileProblems(context.exampleURL("1.3/invalid/get-artifact.yaml"),
		`artifact "missing" not found in "chart"`)
	context.compileProblems(context.exampleURL("1.3/invalid/policy-trigger-notification.yaml"),
		`policies{0}.triggers["upgrade"].event: unknown notification reference in policy "unknown_notification": Lifecycle.removed`,
		`policies{1}.triggers["upgrade"].event: unknown notification reference in policy "wrong_target": upgraded`,
		`policies{2}.triggers["upgrade"].event: unknown notification reference in policy "wrong_interface_type": tosca.interfaces.node.lifecycle.Standard.upgraded`,
		`policies{3}.triggers["upgrade"].event: unknown notification reference in policy "untargeted": Lifecycle.removed`)
	context.compileProblems(context.exampleURL("1.3/invalid/policy-triggers.yaml"),
		`policies{0}.triggers["restore"].action[0].call_operation.operation: unknown operation reference in policy "untargeted": org.example.interfaces.Maintenance.restore`,
		`policies{1}.triggers["backup"].action[0].call_operation.operation: unknown operation reference in node template "unmaintained"`,
		`policies{2}.triggers["backup"].action[0].call_operation.operation: unknown operation reference in node template "unmaintained"`,
		`policies{3}.triggers["backup"].action[0].call_operation.operation: unknown operation reference in node template "maintained": Maintenance.backup`,
		`policies{4}.triggers["backup"].action[0].call_operation.operation: unknown operation reference in node template "maintained": org.example.interfaces.Maintenance.backup.daily`,
		`workflows["backup"].steps["daily"].activities[0].call_operation.operation: unknown operation reference in interface "org.example.interfaces.Maintenance": backup.daily`)
	context.compileProblems(context.exampleURL("1.3/invalid/policy-trigger-event.yaml"),
		`triggers["backup"].event: missing required keyname`)
}

// CSAR examples are zipped at runtime (TOSCA 1.3 chapter 6)
func TestCSAR(t *testing.T) {
	context := NewContext(t)
	defer context.urlContext.Release()

	dir := t.TempDir()
	csar := func(name string) exturl.URL {
		path_ := filepath.Join(dir, name+".csar")
		if err := zipDirectory(filepath.Join(context.root, "examples", "1.3", "csar", name), path_); err != nil {
			t.Fatal(err)
		}
		return context.urlContext.NewFileURL(filepath.ToSlash(path_))
	}

	context.compileProblems(csar("valid"))
	context.compileProblems(csar("malformed-version"),
		`malformed version in TOSCA.meta: '1.0'`)
	// TOSCA 1.3 clause 6.2 requires TOSCA-Meta-File-Version 1.1, but a VNF package may use 1.0 (see sol004-valid)
	context.compileProblems(csar("meta-version-1.0"),
		`TOSCA-Metadata/TOSCA.meta
    "TOSCA-Meta-File-Version" in TOSCA.meta is 1.0, but must be 1.1 for tosca_simple_yaml_1_3`)
	context.compileProblems(csar("missing-created-by"),
		`TOSCA.meta does not contain required "Created-By"`)
	// The strict API used outside of the parser still fails on TOSCA.meta problems
	if _, _, err := csarpkg.GetServiceTemplateURL(contextpkg.TODO(), csar("missing-created-by"), "", ""); (err == nil) || !strings.Contains(err.Error(), `"Created-By"`) {
		t.Errorf("expected TOSCA.meta error from GetServiceTemplateURL, got: %v", err)
	}
	context.compileProblems(csar("missing-entry"),
		`path "Definitions/missing.yaml" not found in archive`)
	context.compileProblems(csar("root-relative-artifact"),
		`artifacts["image"]: artifact file not found relative to the declaring file: Files/image.tar`)
	// All problems are reported together, not just those of the first failing phase
	context.compileProblems(csar("multiple-problems"),
		`malformed version in TOSCA.meta: '1.0'`,
		`unsupported "CSAR-Version" in TOSCA.meta: 1.0`,
		`TOSCA.meta does not contain required "Created-By"`,
		`operations: "null" instead of "map"`,
		`artifacts["image"]: artifact file not found relative to the declaring file: Files/image.tar`)

	// VNF packages (ETSI GS NFV-SOL 004 V3.3.1); see examples/1.3/csar/sol004-generate.py
	context.compileProblems(csar("sol004-valid"))
	context.compileProblems(csar("sol004-problems"),
		`"ETSI-Entry-Manifest" and "Entry-Manifest" do not point to the same value: "vnfd.mf" and "VNFD.mf"`,
		`TOSCA.meta does not contain required "ETSI-Entry-Licenses"`,
		`"ETSI-Entry-Tests" directory not found in archive: "Files/Testing"`,
		`change history file does not have an entry for vnf_package_version "1.0"`,
		`manifest metadata does not contain required "vnfm_info"`,
		`manifest metadata name "vnf_product_name" is included more than once`,
		`manifest metadata name "vnf_vendor" is not one of those specified in table 4.3.2-1`,
		`manifest "vnf_release_date_time" is not formatted according to IETF RFC 3339: "2020-08-01 10:00"`,
		`manifest "compatible_specification_versions" entry is not formatted as <x>.<y>.<z>: "3.3"`,
		`manifest "vnfd_id" is not identical to the VNFD "descriptor_id"`,
		`manifest "Algorithm" is not "sha-256" or "sha-512": "MD5"`,
		`manifest "Hash" of "Files/image.tar" does not match its content`,
		`manifest block of "Files/ChangeLog.txt" does not contain "Hash"`,
		`manifest "Source" not found in archive: "Files/missing.txt"`,
		`manifest does not list file contained in the package: "Files/extra.txt"`,
		`malformed non-MANO artifact set identifier: "ONAP.Events"`,
		`non-MANO artifact is in the root of the archive: "README.txt"`,
		`manifest is not signed`,
		`package does not include an X.509 certificate`,
		`artifact is not signed: no sibling signature file such as "image.tar.sig.cms"`,
		`Files/scripts/install.sh`+"\n"+`    artifact is not signed`,
		`artifacts["image"]: artifact file not found relative to the declaring file: Files/image.tar`,
		`"checksum" of software image artifact "vnf.image" does not match its content`,
		`artifact is not signed: no sibling signature file such as "TOSCA.meta.sig.cms"`,
		`node_templates["generic"].type: VNF node template is of type "tosca.nodes.nfv.VNF" instead of a VNF specific node type derived from it`,
		`substitution_mappings.node_type: "substitution_mappings" do not indicate the VNF specific node type "Example.VNF" of node template "vnf" but "tosca.nodes.nfv.VNF"`)
	context.compileProblems(csar("sol004-signatures"),
		`manifest signature is not a CMS SignedData structure: not a BER-encoded ContentInfo`,
		`package does not include an X.509 certificate`,
		`no X.509 certificate for artifact: neither a sibling certificate file, nor in signature file "Files/image.tar.sig.cms"`,
		`more than one signature file naming scheme is used: "Files/image.tar.sig.cms" and "Files/scripts/install.sig.p7b"`)
	context.compileProblems(csar("sol004-signature-format"),
		`content after the manifest signature`,
		`manifest signature format is not CMS or PKCS#7: "PGP SIGNATURE"`)
	context.compileProblems(csar("sol004-checks"),
		`"ETSI-Entry-Licenses" is not located in block_0 of TOSCA.meta but in block 1`,
		`TOSCA.meta block declares a file that is not in the archive: "Files/scripts/missing.sh"`,
		`change history file does not have an entry for vnf_package_version "1.0"`,
		`"checksum" of software image artifact "vnf.image" does not match its content`,
		`Files/onap/ves.yaml.sig.cms`+"\n"+`    signature file is not a CMS or PKCS#7 signature: SignedData does not have a signer`,
		`more than one certificate file naming scheme is used: "Files/image.tar.cert" and "Files/scripts/install.cert"`,
		`Files/scripts/configure.sh`+"\n"+`    artifact is not signed`,
		`Definitions/vnfd.yaml`+"\n"+`    artifact is not signed`,
		`Files/ChangeLog.txt`+"\n"+`    artifact is not signed`,
		`properties["provider"]: VNF specific node type "Example.VNF" does not indicate the value of property "provider" as a constraint`,
		`properties["product_name"]: VNF specific node type "Example.VNF" does not indicate the value of property "product_name" as the default value`,
		`properties["flavour_description"].default: default value of property "flavour_description" of VNF specific node type "Example.VNF" is not an empty string: " "`,
		`topology_template: VNFD of the single deployment flavour design does not have "substitution_mappings" indicating the VNF specific node type "Example.VNF"`,
		`VNFD of the single deployment flavour design does not describe the internal topology of the VNF: no node templates other than the VNF node template "vnf"`)
	// The CSAR is in a VNF package zip file (option 2 of SOL004 clause 5.1); its manifest has no
	// "compatible_specification_versions", so only the metadata of versions prior to 2.7.1 is required
	// (SOL004 table 4.3.2-1 note 4)
	context.compileProblems(csar("sol004-signed"))
	context.compileProblems(csar("sol004-signed-problems"),
		`VNF package zip file does not contain the signature file of the CSAR: "vnfd.cms"`,
		`VNF package zip file does not contain the certificate file of the CSAR: "vnfd.cert"`,
		`main TOSCA definitions YAML file metadata "template_version" is not "1.1": "1.0"`,
		`change history file not found at the root of the archive: "ChangeLog.txt"`,
		`licensing information directory not found at the root of the archive: "Licenses"`,
		`vnfd.csar!/Files/image.tar`+"\n"+`    artifact is not signed`)
	// The same CSAR without the VNF package zip file is checked only if requested
	context.compileProblems(context.exampleURL("1.3/csar/sol004-signed/package/vnfd.csar"))
	context.compileProblemsWith(context.exampleURL("1.3/csar/sol004-signed/package/vnfd.csar"), func(parserContext *parser.Context) {
		parserContext.SOL004 = true
	}, `manifest block of "vnfd.yaml" does not contain "Hash"`)
}

func (self *Context) exampleURL(url string) exturl.URL {
	return self.urlContext.NewFileURL(path.Join(filepath.ToSlash(self.root), "examples", url))
}

// Compiles and coerces, expecting each of the messages to be contained in a reported problem,
// or no problems at all if there are no messages
func (self *Context) compileProblems(url exturl.URL, messages ...string) {
	self.compileProblemsWith(url, nil, messages...)
}

func (self *Context) compileProblemsWith(url exturl.URL, configure func(*parser.Context), messages ...string) {
	self.tb.(*testing.T).Run(path.Base(url.String()), func(t *testing.T) {
		t.Parallel()

		parserContext := self.parser.NewContext()
		parserContext.URL = url
		if configure != nil {
			configure(parserContext)
		}

		var report string
		normalServiceTemplate, err := parserContext.Parse(contextpkg.TODO())
		problems := parserContext.GetProblems()
		if err == nil {
			if clout, err := normalServiceTemplate.Compile(); err == nil {
				execContext := js.ExecContext{
					Clout:      clout,
					Problems:   problems,
					URLContext: self.urlContext,
				}
				execContext.Resolve()
				execContext.Coerce()
			} else {
				t.Errorf("%s", err.Error())
			}
		} else if problems.Empty() {
			report = err.Error()
		}
		if !problems.Empty() {
			report += problems.ToString(true)
		}

		if len(messages) == 0 {
			if report != "" {
				t.Errorf("expected no problems for %s, got:\n%s", url.String(), report)
			}
			return
		}

		for _, message := range messages {
			if !strings.Contains(report, message) {
				t.Errorf("expected problem %q for %s, got:\n%s", message, url.String(), report)
			}
		}

		// Each problem is identified by a rule of the "explain" catalog
		for _, problem := range problems.Slice() {
			if explain.Match(problem.Message) == nil {
				t.Errorf("no rule explains problem %q for %s", problem.Message, url.String())
			}
		}
	})
}

func zipDirectory(dir string, zipPath string) error {
	file, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := zip.NewWriter(file)
	if err := writer.AddFS(os.DirFS(dir)); err != nil {
		return err
	}
	return writer.Close()
}

func (self *Context) compileFailure(url string, inputs map[string]any) {
	if t, ok := self.tb.(*testing.T); ok {
		t.Run(url, func(t_ *testing.T) {
			t_.Parallel()
			self.compileFailure_(t_, url, inputs)
		})
	} else {
		self.compileFailure_(self.tb, url, inputs)
	}
}

func (self *Context) compileFailure_(t testing.TB, url string, inputs map[string]any) {
	var normalServiceTemplate *normal.ServiceTemplate
	var clout *cloutpkg.Clout
	var err error

	url_ := self.urlContext.NewFileURL(path.Join(filepath.ToSlash(self.root), "examples", url))

	parserContext := self.parser.NewContext()
	parserContext.URL = url_
	parserContext.Inputs = inputs
	if normalServiceTemplate, err = parserContext.Parse(contextpkg.TODO()); err != nil {
		return
	}

	problems := parserContext.GetProblems()
	if clout, err = normalServiceTemplate.Compile(); err != nil {
		return
	}

	execContext := js.ExecContext{
		Clout:      clout,
		Problems:   problems,
		URLContext: self.urlContext,
		History:    true,
		Format:     "yaml",
		Pretty:     true,
	}

	execContext.Resolve()
	execContext.Coerce()

	if problems.Empty() {
		t.Errorf("expected problems for %s", url)
	} else if url == "javascript/err-infinite-loop.yaml" {
		// Verify we got the specific error message
		found := false
		expected := "failed because I am a string, not an error object"
		for _, problem := range problems.Problems {
			if strings.Contains(problem.Message, expected) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("did not find expected error message in problems: %s", problems.ToString(true))
		}
	}
}

//
// Context
//

type Context struct {
	tb         testing.TB
	root       string
	urlContext *exturl.Context
	parser     *parser.Parser
}

func NewContext(tb testing.TB) *Context {
	var root string
	var ok bool
	if root, ok = os.LookupEnv("PUCCINI_TEST_ROOT"); !ok {
		var err error
		if root, err = os.Getwd(); err != nil {
			tb.Errorf("%s", err.Error())
		}
	}

	return &Context{
		tb:         tb,
		root:       root,
		urlContext: exturl.NewContext(),
		parser:     parser.NewParser(),
	}
}

func (self *Context) compileAll() {
	self.compile("legacy/tosca_1_0.yaml", nil)
	self.compile("legacy/tosca_1_1.yaml", nil)
	self.compile("legacy/tosca_1_2.yaml", nil)

	self.compile("1.3/artifacts.yaml", nil)
	self.compile("1.3/attributes.yaml", nil)
	self.compile("1.3/copy.yaml", nil)
	self.compile("1.3/data-types.yaml", nil)
	self.compile("1.3/descriptions.yaml", nil)
	self.compile("1.3/dsl-definitions.yaml", nil)
	self.compile("1.3/functions.yaml", nil)
	self.compile("1.3/inputs-and-outputs.yaml", map[string]any{"ram": "1 GiB"})
	self.compile("1.3/interfaces.yaml", nil)
	self.compile("1.3/metadata.yaml", nil)
	self.compile("1.3/namespaces.yaml", nil)
	self.compile("1.3/policies-and-groups.yaml", nil)
	self.compile("1.3/requirements-and-capabilities.yaml", nil)
	self.compile("1.3/simple-for-nfv.yaml", nil)
	self.compile("1.3/source-and-target.yaml", nil)
	self.compile("1.3/substitution-mapping-client.yaml", nil)
	self.compile("1.3/substitution-mapping.yaml", nil)
	self.compile("1.3/unicode.yaml", nil)
	self.compile("1.3/workflows.yaml", nil)

	self.compile("2.0/artifacts.yaml", nil)
	self.compile("2.0/attributes.yaml", nil)
	self.compile("2.0/copy.yaml", nil)
	self.compile("2.0/data-types.yaml", nil)
	self.compile("2.0/descriptions.yaml", nil)
	self.compile("2.0/dsl-definitions.yaml", nil)
	self.compile("2.0/functions.yaml", nil)
	self.compile("2.0/inputs-and-outputs.yaml", map[string]any{"ram": "1 GiB"})
	self.compile("2.0/interfaces.yaml", nil)
	self.compile("2.0/metadata.yaml", nil)
	self.compile("2.0/namespaces.yaml", nil)
	self.compile("2.0/policies-and-groups.yaml", nil)
	self.compile("2.0/requirements-and-capabilities.yaml", nil)
	self.compile("2.0/source-and-target.yaml", nil)
	self.compile("2.0/substitution-mapping-client.yaml", nil)
	self.compile("2.0/substitution-mapping.yaml", nil)
	self.compile("2.0/unicode.yaml", nil)
	self.compile("2.0/workflows.yaml", nil)

	self.compile("javascript/artifacts.yaml", nil)
	self.compile("javascript/constraints.yaml", nil)
	self.compile("javascript/converters.yaml", nil)
	self.compile("javascript/define.yaml", nil)
	self.compile("javascript/exec.yaml", nil)
	self.compile("javascript/functions.yaml", nil)

	self.compile("openstack/hello-world.yaml", nil)

	self.compile("bpmn/open-loop.yaml", nil)

	self.compile("cloudify/advanced-blueprint-example.yaml", map[string]any{
		"host_ip":                "1.2.3.4",
		"agent_user":             "my_user",
		"agent_private_key_path": "my_key",
	})
	self.compile("cloudify/example.yaml", nil)

	self.compile("hot/hello-world.yaml", map[string]any{
		"username": "test",
	})
}

func (self *Context) compile(url string, inputs map[string]any) {
	if t, ok := self.tb.(*testing.T); ok {
		t.Run(url, func(t_ *testing.T) {
			// Running the tests in parallel is not just for speed;
			// it actually helps us to find concurrency bugs
			t_.Parallel()
			self.compile_(t_, url, inputs)
		})
	} else {
		self.compile_(self.tb, url, inputs)
	}
}

func (self *Context) compile_(t testing.TB, url string, inputs map[string]any) {
	var normalServiceTemplate *normal.ServiceTemplate
	var clout *cloutpkg.Clout
	var err error

	url_ := self.urlContext.NewFileURL(path.Join(filepath.ToSlash(self.root), "examples", url))

	parserContext := self.parser.NewContext()
	parserContext.URL = url_
	parserContext.Inputs = inputs
	if normalServiceTemplate, err = parserContext.Parse(contextpkg.TODO()); err != nil {
		t.Errorf("%s\n%s", err.Error(), parserContext.GetProblems().ToString(true))
		return
	}

	problems := parserContext.GetProblems()
	if clout, err = normalServiceTemplate.Compile(); err != nil {
		t.Errorf("%s\n%s", err.Error(), problems.ToString(true))
		return
	}

	execContext := js.ExecContext{
		Clout:      clout,
		Problems:   problems,
		URLContext: self.urlContext,
		History:    true,
		Format:     "yaml",
		Pretty:     true,
	}

	execContext.Resolve()
	if !problems.Empty() {
		t.Errorf("%s", problems.ToString(true))
		return
	}

	execContext.Coerce()
	if !problems.Empty() {
		t.Errorf("%s", problems.ToString(true))
		return
	}
}
