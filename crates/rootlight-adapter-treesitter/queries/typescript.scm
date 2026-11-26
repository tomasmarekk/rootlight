; Reviewed Tier C/D structural evidence for the pinned TypeScript grammar.
; Captures remain syntax-only and do not promote structural names to deep facts.

; The required program carrier supplies only source-certified const uses.
(program) @signature
(program) @root @module

(internal_module
  name: (identifier) @definition
  body: (statement_block)) @declaration

(program
  (ambient_declaration
    (module
      name: (string) @definition
      body: (statement_block))) @declaration)

; The global alias has its own declaration and name.
(program
  (export_statement "export" "as" "namespace"
    (identifier) @definition) @declaration)

[
  (function_declaration)
  (function_signature)
  (class_declaration)
  (abstract_class_declaration)
  (interface_declaration)
  (type_alias_declaration)
  (enum_declaration)
  (method_definition)
  (method_signature)
  (abstract_method_signature)
  (variable_declarator)
  (type_parameter)
  (mapped_type_clause)
  (infer_type)
] @declaration

[
  (function_declaration name: (identifier) @definition)
  (function_signature name: (identifier) @definition)
  (class_declaration name: (type_identifier) @definition)
  (abstract_class_declaration name: (type_identifier) @definition)
  (interface_declaration name: (type_identifier) @definition)
  (type_alias_declaration name: (type_identifier) @definition)
  (enum_declaration name: (identifier) @definition)
  (method_definition name: [(property_identifier) (identifier)] @definition)
  (method_signature name: [(property_identifier) (identifier)] @definition)
  (abstract_method_signature name: [(property_identifier) (identifier)] @definition)
  (variable_declarator name: (identifier) @definition)
  (type_parameter name: (type_identifier) @definition)
  (mapped_type_clause name: (type_identifier) @definition)
  (infer_type (type_identifier) @definition)
]

; Named class expressions bind their own name inside a dedicated native scope.
(class name: (type_identifier) @definition) @declaration @scope
(class name: (type_identifier) @signature)
; Generic anonymous class parameters require their own native scope too.
(class !name type_parameters: (type_parameters)) @scope

; Only direct ordinary interface member names establish field identity.
(interface_body
  (property_signature name: (property_identifier) @definition) @declaration)

(interface_declaration
  name: (type_identifier)
  body: (interface_body
    (property_signature name: (string) @definition) @declaration))

; Direct named Function return annotations retain their written Function owner.
(function_declaration
  return_type: (type_annotation
    (object_type
      (property_signature name: (property_identifier) @definition) @declaration)))
(function_signature
  return_type: (type_annotation
    (object_type
      (property_signature name: (property_identifier) @definition) @declaration)))

; Parameter names keep their existing span; metadata certifies the full annotation.
[(required_parameter type: (type_annotation (object_type)))
 (optional_parameter type: (type_annotation (object_type)))] @signature
[(required_parameter type: (type_annotation (intersection_type)))
 (optional_parameter type: (type_annotation (intersection_type)))] @signature
[(required_parameter
   type: (type_annotation
     (object_type
       (property_signature name: (property_identifier) @definition) @declaration)))
 (optional_parameter
   type: (type_annotation
     (object_type
       (property_signature name: (property_identifier) @definition) @declaration)))]

; Written Variable type annotations retain their actual declarator owner.
(variable_declarator
  type: (type_annotation
    (object_type
      (property_signature name: (property_identifier) @definition) @declaration)))
(variable_declarator
  type: (type_annotation
    (array_type
      (object_type
        (property_signature name: (property_identifier) @definition) @declaration))))

; Nested object annotations retain the written Interface field that owns them.
(interface_body
  (property_signature
    type: (type_annotation
      (object_type
        (property_signature name: (property_identifier) @definition) @declaration))))

; A single object-element array retains its actual Interface Field owner.
(interface_body
  (property_signature
    type: (type_annotation
      (array_type
        (object_type
          (property_signature name: (property_identifier) @definition) @declaration)))))

; A direct Interface callback return retains the actual written outer Field.
(interface_body
  (property_signature
    type: (type_annotation
      (function_type
        return_type: (object_type
          (property_signature name: (property_identifier) @definition) @declaration)))))

; Nested object annotations retain their direct named Class field owner.
(class_body
  (public_field_definition
    type: (type_annotation
      (object_type
        (property_signature name: (property_identifier) @definition) @declaration))))

; Nested annotations retain the Field of a direct named alias value.
(type_alias_declaration
  value: (object_type
    (property_signature
      type: (type_annotation
        (object_type
          (property_signature name: (property_identifier) @definition) @declaration)))))

; A direct function-type return retains the named Alias that owns the value.
(type_alias_declaration
  value: (function_type
    return_type: (object_type
      (property_signature name: (property_identifier) @definition) @declaration)))

; Named alias values and pure intersection or union paths supply field owners.
(type_alias_declaration
  value: (object_type
    (property_signature name: (property_identifier) @definition) @declaration))
(intersection_type
  (object_type
    (property_signature name: (property_identifier) @definition) @declaration))
(union_type
  (object_type
    (property_signature name: (property_identifier) @definition) @declaration))

; Ordinary written names remain inside their actual named type owner.
(class_body
  (public_field_definition name: (property_identifier) @definition) @declaration)
(enum_body
  (enum_assignment name: (property_identifier) @definition) @declaration)
(enum_body name: (property_identifier) @declaration @definition)

; The name capture keeps written headers separate from full-node export metadata.
(interface_declaration name: (type_identifier) @signature)
(class_declaration name: (type_identifier) @signature)
(abstract_class_declaration name: (type_identifier) @signature)
(enum_declaration name: (identifier) @signature)

(extends_clause value: (_) @signature)
(extends_type_clause type: (_) @signature)
(implements_clause (_) @signature)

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
(import_alias) @import
(import_require_clause (identifier) @declaration @definition)
(import_alias . (identifier) @declaration @definition)
(import_clause (identifier) @declaration @definition)
(namespace_import (identifier) @declaration @definition)
(import_specifier name: (identifier) @declaration @definition)
(import_specifier alias: (identifier) @declaration @definition)
(formal_parameters) @signature
(function_type parameters: (formal_parameters) @scope_type)
(call_signature parameters: (formal_parameters) @scope_type)
(construct_signature parameters: (formal_parameters) @scope_type)
(index_signature
  name: (identifier) @declaration @definition @scope_type
  index_type: (_)
  type: (_)) @scope
(variable_declaration (variable_declarator) @signature)
(for_in_statement kind: "var") @signature
(statement_block) @scope
; Expression objects own written members without declaring a runtime receiver.
(object) @scope
; Source shapes retain written static assignments without naming a runtime value.
(object) @signature
(object (_) @signature)
(object
  (pair key: [(property_identifier) (string) (number)] @definition) @declaration)
(object
  (pair key: (computed_property_name) @definition) @declaration)
(object
  (pair key: (computed_property_name (_) @signature)))
(object
  (shorthand_property_identifier) @declaration @definition)
; Computed object members retain source identity, independently of evaluated keys.
(object
  (method_definition
    name: (computed_property_name (_) @signature) @definition
    body: (statement_block) @signature))
; The key binder belongs to this mapped member, never a sibling type expression.
(index_signature (mapped_type_clause)) @scope
(conditional_type) @scope
(conditional_type right: (_) @signature consequence: (_) @signature)
[(class_declaration type_parameters: (type_parameters))
 (abstract_class_declaration type_parameters: (type_parameters))
 (interface_declaration type_parameters: (type_parameters))
 (type_alias_declaration type_parameters: (type_parameters))] @scope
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
(assignment_expression left: (object_pattern) @signature) @signature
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

[(identifier) (type_identifier) (property_identifier)] @reference
[(undefined) (subscript_expression) (private_property_identifier)] @reference
(with_statement) @signature
[(member_expression) (nested_identifier) (nested_type_identifier)] @reference
[(shorthand_property_identifier) (shorthand_property_identifier_pattern)] @reference
(comment) @comment

((comment) @documentation
  (#match? @documentation "^/\\*\\*"))

[(string) (template_string)] @string

; Candidate enumeration only; the cached native role classifier decides admission.
(object_type) @signature
(interface_body) @signature
(object_type
  (method_signature name: [(property_identifier) (identifier)]) @signature)
(object_type
  (property_signature name: (property_identifier) @definition) @declaration)
(object_type
  (property_signature name: (string) @definition) @declaration)
; Computed properties keep a source identity without evaluating their key.
; A bare key may also carry a separately certified local unique-symbol reference.
(object_type
  (property_signature name: (computed_property_name) @definition) @declaration)

(interface_body
  (property_signature name: (computed_property_name) @definition) @declaration)
