package tosca_v1_3

import (
	"github.com/tliron/go-ard"
	"github.com/tliron/go-puccini/tosca/grammars/tosca_v2_0"
	"github.com/tliron/go-puccini/tosca/parsing"
)

// ParameterDefinition wraps the v2.0 implementation but converts constraints to validation
type ParameterDefinition struct {
	*tosca_v2_0.ParameterDefinition
}

func NewParameterDefinition(context *parsing.Context) *ParameterDefinition {
	return &ParameterDefinition{
		ParameterDefinition: tosca_v2_0.NewParameterDefinition(context),
	}
}

// ([parsing.Reader] signature)
func ReadParameterDefinition(context *parsing.Context) parsing.EntityPtr {
	// Convert "constraints" list (1.x) to "validation" (2.0) before calling v2.0 reader
	if context.Is(ard.TypeMap) {
		if m, ok := context.Data.(ard.Map); ok {
			if c, ok := m["constraints"].(ard.List); ok && len(c) > 0 {
				m["validation"] = ConvertConstraints(context.FieldChild("constraints", c), c)
				delete(m, "constraints")
			}
		}
	}

	// Use the tosca_v2_0 reader directly and return the v2.0 type
	return tosca_v2_0.ReadParameterDefinition(context)
}

func (self *ParameterDefinition) Inherit(parentDefinition *ParameterDefinition) {
	self.ParameterDefinition.Inherit(parentDefinition.ParameterDefinition)
}
