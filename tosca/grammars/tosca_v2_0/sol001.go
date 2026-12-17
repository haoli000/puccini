package tosca_v2_0

import (
	"sort"
	"strings"

	"github.com/tliron/go-ard"
	"github.com/tliron/yamlkeys"
)

// VNFD checks according to ETSI GS NFV-SOL 001 V3.3.1 (2020-09):
//   https://www.etsi.org/deliver/etsi_gs/NFV-SOL/001_099/001/03.03.01_60/gs_NFV-SOL001v030301p.pdf
//
// They apply to the main TOSCA definitions YAML file of a VNF package (ETSI GS NFV-SOL 004).

const SOL001_VNF_NODE_TYPE = "tosca.nodes.nfv.VNF"

// SOL001 clause 6.8.1.8 b)
var sol001VNFTypeProperties = []string{
	"descriptor_id",
	"descriptor_version",
	"provider",
	"product_name",
	"software_version",
	"vnfm_info",
	"flavour_id",
	"flavour_description",
}

// Checks the VNFD in this file. singleFlavour is whether the VNF package does not declare other
// service templates (Other-Definitions in TOSCA.meta, SOL001 clause 6.11.2), so that the VNFD is
// of the single deployment flavour design with one service template (SOL001 clause 6.11.3). Must
// be called after inheritance.
func (self *ServiceFile) CheckSOL001VNFD(singleFlavour bool) {
	if self.ServiceTemplate == nil {
		return
	}

	var vnfs []*NodeTemplate
	var vnfNames []string
	for _, nodeTemplate := range self.ServiceTemplate.NodeTemplates {
		if (nodeTemplate.NodeType != nil) && (sol001VNFBase(nodeTemplate.NodeType) != nil) {
			vnfs = append(vnfs, nodeTemplate)
			vnfNames = append(vnfNames, nodeTemplate.Name)
		}
	}
	if len(vnfs) == 0 {
		return
	}
	sort.Slice(vnfs, func(i, j int) bool { return vnfs[i].Name < vnfs[j].Name })
	sort.Strings(vnfNames)

	checkedTypes := make(map[*NodeType]bool)
	for _, nodeTemplate := range vnfs {
		name := nodeTemplate.Name
		nodeType := nodeTemplate.NodeType
		if nodeType.Name == SOL001_VNF_NODE_TYPE {
			// SOL001 clauses 6.8.1.8 and 6.11
			nodeTemplate.Context.FieldChild("type", nil).ReportPathf(0, "VNF node template is of type %q instead of a VNF specific node type derived from it (ETSI GS NFV-SOL 001 clauses 6.8.1.8 and 6.11)", SOL001_VNF_NODE_TYPE)
			continue
		}
		if !checkedTypes[nodeType] {
			checkedTypes[nodeType] = true
			nodeType.checkSOL001VNFType()
		}

		if singleFlavour {
			// SOL001 clause 6.11.3 d)
			substitutionMappings := self.ServiceTemplate.SubstitutionMappings
			if substitutionMappings == nil {
				self.ServiceTemplate.Context.ReportPathf(0, "VNFD of the single deployment flavour design does not have \"substitution_mappings\" indicating the VNF specific node type %q (ETSI GS NFV-SOL 001 clause 6.11.3)", nodeType.Name)
			} else if (substitutionMappings.NodeType != nil) && (substitutionMappings.NodeType != nodeType) {
				substitutionMappings.Context.FieldChild("node_type", nil).ReportPathf(0, "\"substitution_mappings\" do not indicate the VNF specific node type %q of node template %q but %q (ETSI GS NFV-SOL 001 clause 6.11.3)", nodeType.Name, name, substitutionMappings.NodeType.Name)
			}
		}
	}

	if singleFlavour && (len(self.ServiceTemplate.NodeTemplates) == len(vnfNames)) {
		// SOL001 clause 6.11.3 d): "additional node templates of type Vdu.Compute (or a derived node
		// type), Vdu.VirtualBlockStorage, Vdu.VirtualObjectStorage, Vdu.VirtualFileStorage, VduCp,
		// etc. that define the topology and composition of the VNF flavour"
		self.ServiceTemplate.Context.FieldChild("node_templates", nil).ReportPathf(0, "VNFD of the single deployment flavour design does not describe the internal topology of the VNF: no node templates other than the VNF node template %q (ETSI GS NFV-SOL 001 clause 6.11.3)", strings.Join(vnfNames, "\", \""))
	}
}

// SOL001 clause 6.8.1.8 b) and c)
func (self *NodeType) checkSOL001VNFType() {
	base := sol001VNFBase(self)
	for _, name := range sol001VNFTypeProperties {
		definition, ok := self.PropertyDefinitions[name]
		if !ok {
			// The base type is not that of SOL001
			continue
		}
		context := self.Context
		if definition != base.PropertyDefinitions[name] {
			context = definition.Context
		} else {
			context = context.FieldChild("properties", nil).FieldChild(name, nil)
		}

		indicated := definition.ValidationClause.sol001IndicatesValue()
		if !indicated && (definition.EntrySchema != nil) {
			// E.g. "vnfm_info" (a list)
			indicated = definition.EntrySchema.ValidationClause.sol001IndicatesValue()
		}
		if !indicated {
			context.ReportPathf(0, "VNF specific node type %q does not indicate the value of property %q as a constraint (ETSI GS NFV-SOL 001 clause 6.8.1.8)", self.Name, name)
		}

		if definition.Default == nil {
			context.ReportPathf(0, "VNF specific node type %q does not indicate the value of property %q as the default value (ETSI GS NFV-SOL 001 clause 6.8.1.8)", self.Name, name)
		} else if name == "flavour_description" {
			if value, ok := definition.Default.Context.Data.(string); !ok || (value != "") {
				definition.Default.Context.ReportPathf(0, "default value of property \"flavour_description\" of VNF specific node type %q is not an empty string: %q (ETSI GS NFV-SOL 001 clause 6.8.1.8)", self.Name, definition.Default.Context.Data)
			}
		}
	}
}

// Returns the tosca.nodes.nfv.VNF node type that the node type is or is derived from, nil if none
func sol001VNFBase(nodeType *NodeType) *NodeType {
	seen := make(map[*NodeType]bool)
	for ; (nodeType != nil) && !seen[nodeType]; nodeType = nodeType.Parent {
		seen[nodeType] = true
		if nodeType.Name == SOL001_VNF_NODE_TYPE {
			return nodeType
		}
	}
	return nil
}

// Whether the validation clause indicates values (the "valid_values" and "equal" constraints of
// TOSCA 1.3, also within "and")
func (self *ValidationClause) sol001IndicatesValue() bool {
	if self == nil {
		return false
	}
	switch self.Operator {
	case "valid_values", "equal":
		return true
	case "and":
		for _, argument := range self.Arguments {
			if map_, ok := argument.(ard.Map); ok && (len(map_) == 1) {
				for key := range map_ {
					switch strings.TrimPrefix(yamlkeys.KeyString(key), "$") {
					case "valid_values", "equal":
						return true
					}
				}
			}
		}
	}
	return false
}
