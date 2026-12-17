package parser

import (
	contextpkg "context"
	"errors"
	"fmt"

	"github.com/tliron/go-puccini/normal"
)

// All phases run even if earlier phases reported problems, so that all problems are reported
// together; the result is still an error if there are any problems. We only stop if the root
// could not be read at all, or if a phase fails on entities left incomplete by earlier problems.
func (self *Context) Parse(context contextpkg.Context) (*normal.ServiceTemplate, error) {
	// Phase 1: Read
	ok := self.ReadRoot(context, self.URL, self.Bases, "")
	self.MergeProblems()
	problems := self.GetProblems()

	if !ok {
		// The archive can still be checked
		self.CheckPackage(context, nil)
		return nil, errors.New("read error")
	}

	var normalServiceTemplate *normal.ServiceTemplate
	if !self.runPhases(func() {
		// Phase 2: Namespaces
		self.AddNamespaces()
		self.LookupNames()

		// Phase 3: Hierarchies
		self.AddHierarchies()

		// Phase 4: Inheritance
		self.Inherit(nil)

		self.SetInputs(self.Inputs)

		// Phase 5: Rendering
		self.Render()
		self.MergeProblems()

		// Phase 6: Normalization
		normalServiceTemplate, ok = self.Normalize()
		// Normalization can report problems in imported units, e.g. invalid artifact URLs
		self.MergeProblems()
	}) {
		self.CheckPackage(context, nil)
		return nil, errors.New("parsing problems")
	}

	self.CheckPackage(context, normalServiceTemplate)

	if !ok || !problems.Empty() {
		return nil, errors.New("parsing problems")
	}

	return normalServiceTemplate, nil
}

// Returns false if a phase panicked after earlier problems (the panic is then reported as a problem)
func (self *Context) runPhases(phases func()) (ok bool) {
	problems := self.GetProblems()

	defer func() {
		if r := recover(); r != nil {
			self.MergeProblems()
			if problems.Empty() {
				// Not caused by earlier problems
				panic(r)
			}
			problems.ReportError(fmt.Errorf("could not continue validation after the problems above: %v", r))
			ok = false
		}
	}()

	phases()
	return true
}
