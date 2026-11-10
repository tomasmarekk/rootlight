; Dedicated written Jsonnet syntax; native dialect and scope proof gates every name.
(source_file) @root @module
(source_file) @signature @expression
(bind) @declaration @scope
(bind) @signature @expression
(bind (ident) @definition)
(field) @declaration @scope
(field) @signature @expression
(field (field_name (ident) @definition))
(param) @declaration
(param (ident) @definition)
(ident_ref (ident) @scope @reference)
[(suffix_apply) (import_expr) (object) (array) (for_spec) (if_spec) (function_expr)] @expression
[(line_comment) (block_comment)] @comment
[(string) (verbatim_string) (string_block)] @string
