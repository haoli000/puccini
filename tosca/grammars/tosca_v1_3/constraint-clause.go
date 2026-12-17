package tosca_v1_3

import (
	"github.com/tliron/go-ard"
	"github.com/tliron/go-puccini/assets/tosca/profiles"
	"github.com/tliron/go-puccini/tosca/grammars/tosca_v2_0"
	"github.com/tliron/go-puccini/tosca/parsing"
	"github.com/tliron/yamlkeys"
)

// TOSCA 1.x constraint clauses reuse the TOSCA 2.0 validation scriptlets, plus the
// 1.x-only operators that were removed in TOSCA 2.0

var ConstraintClauseScriptlets = withScriptlets(tosca_v2_0.ValidationClauseScriptlets, map[string]string{
	parsing.MetadataValidationPrefix + "length":       profiles.GetString("implicit/1.3/js/constraints/length.js"),
	parsing.MetadataValidationPrefix + "valid_values": profiles.GetString("implicit/1.3/js/constraints/valid_values.js"),
})

var ConstraintClauseNativeArgumentIndexes = tosca_v2_0.ValidationClauseNativeArgumentIndexes

// Override the reader to ensure it has access to the correct operators
func ReadConstraintClause(context *parsing.Context) parsing.EntityPtr {
	// Create a new context with the right scriptlet namespace
	contextWithScriptlets := context.Clone(context.Data)
	contextWithScriptlets.ScriptletNamespace = DefaultScriptletNamespace

	// Call the v2.0 implementation with our enhanced context
	return tosca_v2_0.ReadValidationClause(contextWithScriptlets)
}

func withScriptlets(base map[string]string, extra map[string]string) map[string]string {
	merged := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	return merged
}

// ConvertConstraints converts a TOSCA 1.x "constraints" list into a TOSCA 2.0 validation clause
// (the context is that of the list)
func ConvertConstraints(context *parsing.Context, constraints ard.List) ard.Value {
	for index, clause := range constraints {
		ValidateConstraintClause(context.ListChild(index, clause))
	}
	if len(constraints) == 1 {
		return constraints[0]
	}
	return ard.Map{"$and": constraints}
}

// ValidateConstraintClause validates operand shapes that are lost once the clause is read, because
// list operands are spread into the scriptlet's arguments
//
// [TOSCA-Simple-Profile-YAML-v1.3] @ 3.6.3: "valid_values: <list>"
func ValidateConstraintClause(context *parsing.Context) {
	if m, ok := context.Data.(ard.Map); ok && (len(m) == 1) {
		for key, operand := range m {
			if yamlkeys.KeyString(key) == "valid_values" {
				if _, ok := operand.(ard.List); !ok {
					context.FieldChild(key, operand).ReportValueMalformed("valid_values", "not a list")
				}
			}
		}
	}
}

// ([parsing.Reader] signature)
// [TOSCA-Simple-Profile-YAML-v1.3] @ 3.6.5: "<property_name>: <constraint_clause>" or a list of clauses
func ReadPropertyFilterConstraints(context *parsing.Context) parsing.EntityPtr {
	if list, ok := context.Data.(ard.List); ok {
		for index, clause := range list {
			ValidateConstraintClause(context.ListChild(index, clause))
		}
	} else {
		ValidateConstraintClause(context)
	}
	return tosca_v2_0.ReadPropertyFilter(context)
}
