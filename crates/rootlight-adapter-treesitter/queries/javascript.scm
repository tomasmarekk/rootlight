; Reviewed Tier C/D structural evidence for the pinned JavaScript grammar.
; Captures describe source structure only; no name resolution is inferred.

(program) @root @module @signature

[
  (function_declaration)
  (class_declaration)
  (method_definition)
  (variable_declarator)
] @declaration

[
  (function_declaration name: (identifier) @definition)
  (class_declaration name: (type_identifier) @definition)
  (method_definition name: [(property_identifier) (identifier)] @definition)
  (variable_declarator name: (identifier) @definition)
]

(import_statement) @import
(import_statement source: (string) @signature)
(import_clause (identifier) @signature)
(namespace_import (identifier) @signature)
(import_specifier) @signature
(import_specifier name: [(identifier) (string)] @signature)
(export_statement declaration: (_) @signature)
(export_statement "default" value: (_) @signature)
(export_statement source: (string) @signature) @signature
(namespace_export [(identifier) (string)] @signature)
; Optional references need a separate pattern from the identity-only signature pass.
(namespace_export [(identifier) (string)] @reference)
(export_specifier name: (string) @reference)
(export_specifier alias: (string) @reference)
(export_specifier) @signature
(export_specifier name: [(identifier) (string)] @signature)
(export_specifier alias: [(identifier) (string)] @signature)
(import_clause (identifier) @declaration @definition)
(namespace_import (identifier) @declaration @definition)
(import_specifier name: (identifier) @declaration @definition)
(import_specifier alias: (identifier) @declaration @definition)
(formal_parameters) @signature
(variable_declaration (variable_declarator) @signature)
(for_in_statement kind: "var") @signature
(statement_block) @scope
; Source-only owners do not change existing lexical or method ancestry.
(object) @scope @signature
(object (_) @signature)
(object
  (pair key: [(property_identifier) (string) (number)] @definition) @declaration)
(object (shorthand_property_identifier) @declaration @definition)
(generator_function_declaration name: (identifier) @definition) @declaration
(function_expression name: (identifier) @definition) @declaration
(generator_function name: (identifier) @definition) @declaration
; Binding ancestry distinguishes declarations from assignments and excludes keys/default values.
(required_parameter pattern: (identifier) @declaration @definition)
(required_parameter name: (identifier) @declaration @definition)
(optional_parameter pattern: (identifier) @declaration @definition)
(optional_parameter name: (identifier) @declaration @definition)
(arrow_function parameter: (identifier) @declaration @definition)
(array_pattern (identifier) @declaration @definition)
(object_pattern (shorthand_property_identifier_pattern) @declaration @definition)
(pair_pattern value: (identifier) @declaration @definition)
(assignment_pattern left: (identifier) @declaration @definition)
(object_assignment_pattern left: (shorthand_property_identifier_pattern) @declaration @definition)
(rest_pattern (identifier) @declaration @definition)
(catch_clause parameter: (identifier) @declaration @definition)
(for_in_statement left: (identifier) @declaration @definition)
[(for_statement) (for_in_statement) (catch_clause) (switch_body) (class_static_block)] @scope

[(function_declaration) (function_expression) (generator_function_declaration)
 (generator_function) (arrow_function) (method_definition) (function_signature)
 (method_signature) (abstract_method_signature) (function_type) (constructor_type)
 (call_signature) (construct_signature)] @scope
; Identifier and member effects retain the operation without target proof.
[(assignment_expression
   left: [(identifier) (undefined) (member_expression) (subscript_expression)])
 (augmented_assignment_expression
   left: [(identifier) (member_expression) (subscript_expression)])
 (update_expression
   argument: [(identifier) (undefined) (member_expression) (subscript_expression)])
 (unary_expression
   operator: "delete"
   argument: [(member_expression) (subscript_expression)])] @signature

; Preserve the complete native callee; classification supplies no target proof.
(call_expression function: (_) @call)
(new_expression constructor: (_) @call)
[(identifier) (property_identifier)] @reference
[(undefined) (subscript_expression) (private_property_identifier)] @reference
(with_statement) @signature
(member_expression) @reference
[(shorthand_property_identifier) (shorthand_property_identifier_pattern)] @reference
(comment) @comment

((comment) @documentation
  (#match? @documentation "^/\\*\\*"))

[(string) (template_string)] @string
