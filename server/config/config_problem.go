// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package config

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/go-playground/validator/v10"
	"github.com/go-viper/mapstructure/v2"
)

// ProblemKind classifies a user-facing configuration problem.
type ProblemKind string

const (
	configProblemDecode     ProblemKind = "decode"
	configProblemUnknownKey ProblemKind = "unknown_key"
	configProblemValidation ProblemKind = "validation"
)

// Problem describes a single canonical configuration problem.
type Problem struct {
	Kind    ProblemKind `mapstructure:"-"`
	Path    string      `mapstructure:"-"`
	Message string      `mapstructure:"-"`
}

// NewValidationProblem returns a formatted single validation problem.
func NewValidationProblem(path string, message string) error {
	return formatConfigProblems([]Problem{
		{
			Kind:    configProblemValidation,
			Path:    path,
			Message: message,
		},
	})
}

// ProblemsError is a configuration error that keeps the problems it reports, so that a caller can tell the
// setting of each problem from its rule instead of reading them out of the text.
type ProblemsError struct {
	problems []Problem `mapstructure:"-"`
	text     string    `mapstructure:"-"`
}

// Error returns the problems as one text.
func (e *ProblemsError) Error() string {
	return e.text
}

// Problems returns the problems the error reports.
func (e *ProblemsError) Problems() []Problem {
	return slices.Clone(e.problems)
}

// ProblemsOf returns the problems a configuration error reports, or nil when err carries none.
func ProblemsOf(err error) []Problem {
	if problems, ok := errors.AsType[*ProblemsError](err); ok {
		return problems.Problems()
	}

	return nil
}

// formatConfigProblems sorts the problems and returns them as one error that keeps them.
func formatConfigProblems(problems []Problem) error {
	if len(problems) == 0 {
		return nil
	}

	sort.SliceStable(problems, func(left int, right int) bool {
		if problems[left].Path == problems[right].Path {
			if problems[left].Kind == problems[right].Kind {
				return problems[left].Message < problems[right].Message
			}

			return problems[left].Kind < problems[right].Kind
		}

		return problems[left].Path < problems[right].Path
	})

	parts := make([]string, 0, len(problems))
	for _, problem := range problems {
		if problem.Path == "" {
			parts = append(parts, problem.Message)

			continue
		}

		parts = append(parts, fmt.Sprintf("field '%s' %s", problem.Path, problem.Message))
	}

	text := "configuration errors:\n- " + strings.Join(parts, "\n- ")
	if len(parts) == 1 {
		text = "configuration errors: " + parts[0]
	}

	return &ProblemsError{problems: problems, text: text}
}

func formatDecodeErrors(err error) error {
	if err == nil {
		return nil
	}

	problems := make([]Problem, 0)

	for _, decodeErr := range collectDecodeErrors(err) {
		problems = append(problems, Problem{
			Kind:    configProblemDecode,
			Path:    decodeErr.Name(),
			Message: decodeErrorMessage(decodeErr.Unwrap()),
		})
	}

	if len(problems) == 0 {
		return err
	}

	return formatConfigProblems(problems)
}

// formatValidationErrorsBelow formats the errors of a validated part of the document. root replaces the first
// segment of every struct namespace, such as FileSettings.Runtime.Secrets.Vault for a validated vault section, so
// that the problems name configuration paths; an empty root keeps the namespaces as they are.
func formatValidationErrorsBelow(validationErrors validator.ValidationErrors, root string) error {
	problems, err := validationProblemsBelow(validationErrors, root)
	if err != nil {
		return err
	}

	return formatConfigProblems(problems)
}

// validationProblemsBelow turns the errors of a validated part of the document into problems named by their
// configuration path; root works as for formatValidationErrorsBelow.
func validationProblemsBelow(validationErrors validator.ValidationErrors, root string) ([]Problem, error) {
	schemaIndex, err := getConfigSchemaIndex()
	if err != nil {
		return nil, err
	}

	problems := make([]Problem, 0, len(validationErrors))

	for _, fieldErr := range validationErrors {
		namespace := fieldErr.StructNamespace()
		if _, rest, found := strings.Cut(namespace, "."); root != "" && found {
			namespace = root + "." + rest
		}

		path := schemaIndex.configPathFromStructNamespace(namespace)
		if path == "" {
			path = namespace
		}

		message := fmt.Sprintf("failed validation rule '%s'", fieldErr.Tag())
		if fieldErr.Param() != "" {
			message = fmt.Sprintf("%s (parameter: %s)", message, fieldErr.Param())
		}

		problems = append(problems, Problem{
			Kind:    configProblemValidation,
			Path:    path,
			Message: message,
		})
	}

	return problems, nil
}

func decodeErrorMessage(err error) string {
	switch typed := err.(type) {
	case *mapstructure.ParseError:
		return fmt.Sprintf("cannot parse value as '%s': %s", typed.Expected.Type(), typed.Err)
	case *mapstructure.UnconvertibleTypeError:
		return fmt.Sprintf("expects type '%s', got '%T'", typed.Expected.Type(), typed.Value)
	default:
		return err.Error()
	}
}

func collectDecodeErrors(err error) []*mapstructure.DecodeError {
	if err == nil {
		return nil
	}

	if joined, ok := errors.AsType[interface {
		error
		Unwrap() []error
	}](err); ok {
		problems := make([]*mapstructure.DecodeError, 0)
		for _, nested := range joined.Unwrap() {
			problems = append(problems, collectDecodeErrors(nested)...)
		}

		return problems
	}

	if decodeErr, ok := errors.AsType[*mapstructure.DecodeError](err); ok {
		return []*mapstructure.DecodeError{decodeErr}
	}

	return nil
}
