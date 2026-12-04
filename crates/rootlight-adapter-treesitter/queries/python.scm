; Reviewed Tier C/D structural evidence for the pinned Python grammar.
; Captures are deliberately syntax-only and never imply resolved semantics.

(module) @root @module @signature

[
  (function_definition)
  (class_definition)
] @declaration

[
  (function_definition name: (identifier) @definition)
  (class_definition name: (identifier) @definition)
]

; Only direct named-function formal binders declare parameters. Native name
; fields keep annotation/default expressions and lambda binders out of identity.
(function_definition
  parameters: (parameters
    (identifier) @declaration @definition))

(function_definition
  parameters: (parameters
    (typed_parameter
      . (identifier) @definition) @declaration))

(function_definition
  parameters: (parameters
    (default_parameter name: (identifier) @definition) @declaration))

(function_definition
  parameters: (parameters
    (typed_default_parameter name: (identifier) @definition) @declaration))

(function_definition
  parameters: (parameters
    (list_splat_pattern (identifier) @definition) @declaration))

(function_definition
  parameters: (parameters
    (dictionary_splat_pattern (identifier) @definition) @declaration))

(function_definition
  parameters: (parameters
    (typed_parameter
      (list_splat_pattern (identifier) @definition)) @declaration))

(function_definition
  parameters: (parameters
    (typed_parameter
      (dictionary_splat_pattern (identifier) @definition)) @declaration))

(type_parameter (type) @declaration @definition)

(lambda) @declaration
(lambda "lambda" @definition)

(lambda parameters: (lambda_parameters (identifier) @declaration @definition))
(lambda parameters: (lambda_parameters (default_parameter name: (identifier) @definition) @declaration))
(lambda parameters: (lambda_parameters (list_splat_pattern (identifier) @definition) @declaration))
(lambda parameters: (lambda_parameters (dictionary_splat_pattern (identifier) @definition) @declaration))

(function_definition body: (block) @scope_type)
(class_definition body: (block) @scope_type)
(module (class_definition) @signature)
(class_definition superclasses: (argument_list
  [(expression) (list_splat) (parenthesized_expression)] @signature))
(lambda body: (_) @scope_type)

[
  (list_comprehension)
  (set_comprehension)
  (dictionary_comprehension)
  (generator_expression)
] @declaration

[
  (list_comprehension body: (_) . (for_in_clause "for" @definition right: (_) @scope_type))
  (set_comprehension body: (_) . (for_in_clause "for" @definition right: (_) @scope_type))
  (dictionary_comprehension body: (_) . (for_in_clause "for" @definition right: (_) @scope_type))
  (generator_expression body: (_) . (for_in_clause "for" @definition right: (_) @scope_type))
]

; Assignment capture is only a candidate; native whole-file proof admits
; a unique simple module binder and records all other binding gaps explicitly.
(module (expression_statement (assignment) @declaration))
(module (expression_statement (assignment left: (identifier) @definition)))
; A scope directive can select any written name in a chain.
(assignment right: (assignment left: (identifier) @definition) @declaration)
; Local candidates require a complete, function-owned binder census.
(function_definition body: (block (expression_statement (assignment) @declaration)))
(function_definition body: (block
  (expression_statement (assignment left: (identifier) @definition))))
; Conditional blocks do not create Python lexical owners. Native ancestry and
; binder proof admit only module-owned identities, without definite assignment.
[
  (if_statement consequence: (block (expression_statement (assignment) @declaration)))
  (elif_clause consequence: (block (expression_statement (assignment) @declaration)))
  (else_clause body: (block (expression_statement (assignment) @declaration)))
]
[
  (if_statement consequence: (block
    (expression_statement (assignment left: (identifier) @definition))))
  (elif_clause consequence: (block
    (expression_statement (assignment left: (identifier) @definition))))
  (else_clause body: (block
    (expression_statement (assignment left: (identifier) @definition))))
]
(assignment) @signature
(augmented_assignment) @signature
(module (for_statement) @signature)

; A verified receiver field contributes identity and typed effects. Keep these
; probes in the identity scan while ordinary unresolved effects stay optional.
[
  (assignment)
  (augmented_assignment)
  (for_statement)
  (for_in_clause)
  (with_item)
  (attribute)
] @expression @scope

[
  (assignment)
  (augmented_assignment)
  (named_expression)
  (for_statement)
  (for_in_clause)
  (with_item)
  (except_clause)
  (case_clause)
  (attribute)
  (member_type)
  (subscript)
  (generic_type)
  (dotted_name)
  (identifier)
] @expression

[(import_statement) (import_from_statement) (future_import_statement)] @import
; Local import slots are certified during the required identity scan.
[(import_statement) (import_from_statement)] @signature
; The required context witness records the limits of this lexical subset.
(function_definition) @signature
(parameters) @signature
(block) @scope
(call function: (_) @call)
; Keep a certified bare callee's value read in the exact identity capture.
(call function: (identifier) @expression @scope)
; Pairing keeps certified references in identity extraction. The separate
; reference pattern preserves every unproved optional source use.
(identifier) @scope @reference
(identifier) @reference
(comment) @comment

(module
  . (expression_statement (string) @documentation))

(function_definition
  body: (block
    . (expression_statement (string) @documentation)))

(class_definition
  body: (block
    . (expression_statement (string) @documentation)))

(string) @string
