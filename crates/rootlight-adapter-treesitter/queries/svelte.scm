; Dedicated written Svelte markup; template/runtime bindings remain unavailable.
(document) @root @module @signature
(element (start_tag (tag_name) @definition)) @declaration
(element (self_closing_tag (tag_name) @definition)) @declaration
(script_element (start_tag (tag_name) @definition)) @declaration
(style_element (start_tag (tag_name) @definition)) @declaration
(attribute (attribute_name) @definition) @declaration
[(raw_text) (svelte_raw_text) (expression) (erroneous_end_tag)] @signature
[(attribute_value) (text) (entity)] @string
(comment) @comment @documentation
