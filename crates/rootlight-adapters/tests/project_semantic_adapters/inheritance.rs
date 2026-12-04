//! Inheritance edges must identify declared bases, not generic constraints or
//! same-spelled types from unrelated modules.

use super::*;

#[test]
fn typescript_generic_constraints_do_not_become_inheritance() {
    let source = concat!(
        "class Constraint {}\n",
        "class Parent {}\n",
        "interface Contract {}\n",
        "function operate<T extends Constraint>(value: T) {}\n",
        "type Alias<T extends Constraint> = T;\n",
        "class Child<T extends Constraint> extends Parent implements Contract {}\n",
    );
    let fixture = ProjectFixture::new(["main.ts"], [source], SemanticProjectLanguage::TypeScript);
    let output = analyze_with_real_parser(&fixture);
    let entities = &output.document().entities;
    let child = entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Child")
        .expect("child class is indexed");
    let parent = entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Parent")
        .expect("parent class is indexed");
    let contract = entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Interface && entity.canonical_name == "Contract")
        .expect("interface is indexed");
    let inheritance = output
        .document()
        .relations
        .iter()
        .filter(|relation| {
            matches!(
                relation.predicate,
                RelationPredicate::Extends | RelationPredicate::Implements
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(inheritance.len(), 2, "generic bounds are not inheritance");
    assert!(inheritance.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(child.id)
            && relation.predicate == RelationPredicate::Extends
            && relation.object == rootlight_ir::RelationEndpoint::Entity(parent.id)
    }));
    assert!(inheritance.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(child.id)
            && relation.predicate == RelationPredicate::Implements
            && relation.object == rootlight_ir::RelationEndpoint::Entity(contract.id)
    }));
}

#[test]
fn typescript_inheritance_requires_a_source_backed_import() {
    for (source, imported) in [
        ("class Child extends Base {}", false),
        (
            "import {Base as Alias} from './provider'; class Child extends Alias {}",
            true,
        ),
        (
            "import * as Namespace from './provider'; class Child extends Namespace.Base {}",
            true,
        ),
    ] {
        let fixture = ProjectFixture::new(
            ["main.ts", "provider.ts"],
            [source, "export class Base {}"],
            SemanticProjectLanguage::TypeScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let child = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Child")
            .expect("child class is indexed");
        let provider = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Base")
            .expect("provider class is indexed");
        let bound = output.document().relations.iter().any(|relation| {
            relation.subject == rootlight_ir::RelationEndpoint::Entity(child.id)
                && relation.predicate == RelationPredicate::Extends
                && relation.object == rootlight_ir::RelationEndpoint::Entity(provider.id)
        });
        assert_eq!(bound, imported, "{source}");
    }
}

#[test]
fn typescript_heritage_binds_the_written_type_and_value_names() {
    let main = concat!(
        "import Direct from './barrel';\n",
        "import * as Namespace from './barrel';\n",
        "import type MustNotUse from './barrel';\n",
        "import type {Shape, Other} from './provider';\n",
        "declare function decorate<T>(value: T): T;\n",
        "declare function mixin<T>(value: T): T;\n",
        "interface Multi\n  extends Shape<'extends'>,\n    /* gap between bases */ Other {}\n",
        "class DirectChild extends Direct {}\n",
        "@decorate\nclass QualifiedChild extends Namespace.default {}\n",
        "class DynamicChild extends mixin(Direct) {}\n",
        "class TypeOnlyChild extends MustNotUse {}\n",
    );
    let fixture = ProjectFixture::new(
        ["main.ts", "barrel.ts", "provider.ts"],
        [
            main,
            "import {Base as Constructor} from './provider'; export default Constructor;",
            "export interface Shape<T> { value: T }; export interface Other {};
             export declare const Base: new () => Shape<string>;",
        ],
        SemanticProjectLanguage::TypeScript,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let entity = |name: &str, kind: EntityKind| {
        document
            .entities
            .iter()
            .find(|entity| entity.canonical_name == name && entity.kind == kind)
            .unwrap_or_else(|| panic!("expected {name} ({kind:?})"))
    };
    let endpoint = |name, kind| rootlight_ir::RelationEndpoint::Entity(entity(name, kind).id);
    let edges = |name, kind| {
        document.relations.iter().filter(move |edge| {
            edge.subject == endpoint(name, kind) && edge.predicate == RelationPredicate::Extends
        })
    };
    for (owner, owner_kind, base, base_kind, written) in [
        (
            "Multi",
            EntityKind::Interface,
            "Shape",
            EntityKind::Interface,
            "Shape<'extends'>",
        ),
        (
            "Multi",
            EntityKind::Interface,
            "Other",
            EntityKind::Interface,
            "Other {}",
        ),
        (
            "DirectChild",
            EntityKind::Class,
            "Base",
            EntityKind::Variable,
            "Direct {}",
        ),
        (
            "QualifiedChild",
            EntityKind::Class,
            "Base",
            EntityKind::Variable,
            "Namespace.default",
        ),
    ] {
        let start = main.find(written).expect("authored base expression");
        let token_len = written.split(['<', ' ']).next().unwrap().len();
        let matching: Vec<_> = edges(owner, owner_kind)
            .filter(|edge| edge.object == endpoint(base, base_kind))
            .collect();
        assert_eq!(matching.len(), 1, "{owner} extends {base}");
        let span = matching[0]
            .evidence
            .source
            .as_ref()
            .expect("written base evidence")
            .span();
        assert_eq!(
            (span.start_byte(), span.end_byte()),
            (start as u64, (start + token_len) as u64)
        );
    }
    assert_eq!(edges("DynamicChild", EntityKind::Class).count(), 0);
    assert!(
        edges("TypeOnlyChild", EntityKind::Class)
            .all(|edge| edge.object != endpoint("Base", EntityKind::Variable))
    );
}

#[test]
fn python_function_parameters_do_not_become_base_classes() {
    let source = "class Parent:\n    pass\nclass Child(Parent):\n    pass\ndef helper(Parent):\n    return Parent\n";
    let fixture = ProjectFixture::new(["main.py"], [source], SemanticProjectLanguage::Python);
    let output = analyze_with_real_parser(&fixture);
    let entities = &output.document().entities;
    let child = entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Child")
        .expect("child class is indexed");
    let parent = entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Parent")
        .expect("parent class is indexed");
    let inheritance = output
        .document()
        .relations
        .iter()
        .filter(|relation| relation.predicate == RelationPredicate::Extends)
        .collect::<Vec<_>>();
    assert_eq!(inheritance.len(), 1);
    assert_eq!(
        inheritance[0].subject,
        rootlight_ir::RelationEndpoint::Entity(child.id)
    );
    assert_eq!(
        inheritance[0].object,
        rootlight_ir::RelationEndpoint::Entity(parent.id)
    );
}

#[test]
fn python_class_bases_keep_written_positions_and_the_evaluating_scope() {
    let source = concat!(
        "import external as provider\n\n",
        "class Parent:\n",
        "    pass\n\n",
        "class Child(Parent, provider.Remote, Mapping[Key, Value], metaclass=Meta):\n",
        "    class Parent:\n",
        "        pass\n",
    );
    let fixture = ProjectFixture::new(
        ["main.py", "other.py"],
        [source, "class Parent:\n    pass\n"],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let module = document
        .entities
        .iter()
        .find(|candidate| {
            candidate.kind == EntityKind::Module
                && candidate
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == file)
        })
        .unwrap();
    let declaration = source.find("class Parent").unwrap() + "class ".len();
    let parents = document
        .occurrences
        .iter()
        .filter(|site| {
            site.role == OccurrenceRole::Definition
                && site.source.span() == span(file, declaration, declaration + "Parent".len())
        })
        .collect::<Vec<_>>();
    let [parent] = parents.as_slice() else {
        panic!("one written outer Parent definition");
    };
    let OccurrenceTarget::Resolved { symbol: parent } = parent.target else {
        panic!("the written outer Parent has an identity");
    };
    let child = document
        .entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Child")
        .unwrap();
    let authored = [
        (
            "Parent",
            source.find("Child(Parent").unwrap() + "Child(".len(),
        ),
        ("provider.Remote", source.find("provider.Remote").unwrap()),
        (
            "Mapping[Key, Value]",
            source.find("Mapping[Key, Value]").unwrap(),
        ),
    ];
    for (spelling, start) in authored {
        let geometry = span(file, start, start + spelling.len());
        let sites = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span() == geometry && site.role == OccurrenceRole::InheritanceUse
            })
            .collect::<Vec<_>>();
        let [site] = sites.as_slice() else {
            panic!("one complete authored base {spelling}");
        };
        assert_eq!(site.enclosing, Some(module.id));
        if spelling == "Parent" {
            let effects = document
                .occurrences
                .iter()
                .filter(|effect| effect.source.span() == geometry)
                .map(|effect| (effect.role, effect.syntax_kind.as_str(), &effect.target))
                .collect::<Vec<_>>();
            assert_eq!(
                site.target,
                OccurrenceTarget::Resolved { symbol: parent },
                "{effects:?}"
            );
        } else {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        }
    }
    let parent_site = span(file, authored[0].1, authored[0].1 + authored[0].0.len());
    for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
        let sites = document
            .occurrences
            .iter()
            .filter(|site| site.role == role && site.source.span() == parent_site)
            .collect::<Vec<_>>();
        let [site] = sites.as_slice() else {
            panic!("one authored {role:?} for Parent");
        };
        assert_eq!(site.enclosing, Some(module.id));
        assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: parent });
    }
    let edges = document
        .relations
        .iter()
        .filter(|relation| {
            relation.predicate == RelationPredicate::Extends
                && relation.subject == RelationEndpoint::Entity(child.id)
        })
        .collect::<Vec<_>>();
    let [edge] = edges.as_slice() else {
        panic!("one proven repository base for Child");
    };
    assert_eq!(edge.object, RelationEndpoint::Entity(parent));
    assert_eq!(edge.evidence.source.as_ref().unwrap().span(), parent_site);
}

#[test]
fn python_class_base_imports_require_the_written_binding_to_be_available() {
    let source = concat!(
        "from provider import Root as Parent\n",
        "class Direct(Parent):\n",
        "    pass\n",
        "if enabled:\n",
        "    from provider import Root as Conditional\n",
        "class Possible(Conditional):\n",
        "    pass\n",
        "class Later(Before):\n",
        "    pass\n",
        "from provider import Root as Before\n",
    );
    let fixture = ProjectFixture::new(
        ["main.py", "provider.py", "unrelated.py"],
        [source, "class Root:\n    pass\n", "class Root:\n    pass\n"],
        SemanticProjectLanguage::Python,
    );
    let result = analyze_with_real_parser(&fixture);
    let document = result.document();
    let file = fixture.sources[0].span().file();
    let provider = fixture.sources[1].span().file();
    let base = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Class
                && entity.canonical_name == "Root"
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == provider)
        })
        .unwrap();
    let module = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Module
                && entity
                    .evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.span().file() == file)
        })
        .unwrap();
    for (class, spelling, resolved) in [
        ("Direct", "Parent", true),
        ("Possible", "Conditional", false),
        ("Later", "Before", false),
    ] {
        let prefix = format!("{class}(");
        let start = source.find(&prefix).unwrap() + prefix.len();
        let geometry = span(file, start, start + spelling.len());
        let elements = document
            .occurrences
            .iter()
            .filter(|site| {
                site.source.span() == geometry && site.role == OccurrenceRole::InheritanceUse
            })
            .collect::<Vec<_>>();
        let [site] = elements.as_slice() else {
            panic!("one authored base for {class}");
        };
        assert_eq!(site.enclosing, Some(module.id));
        if resolved {
            assert_eq!(site.target, OccurrenceTarget::Resolved { symbol: base.id });
            for role in [OccurrenceRole::Read, OccurrenceRole::Reference] {
                let effects = document
                    .occurrences
                    .iter()
                    .filter(|site| site.source.span() == geometry && site.role == role)
                    .collect::<Vec<_>>();
                let [effect] = effects.as_slice() else {
                    panic!("one {role:?} for {class}");
                };
                assert_eq!(effect.enclosing, Some(module.id));
                assert_eq!(
                    effect.target,
                    OccurrenceTarget::Resolved { symbol: base.id }
                );
            }
        } else {
            assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
        }
        let subject = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == class)
            .unwrap();
        let edges = document
            .relations
            .iter()
            .filter(|edge| {
                edge.predicate == RelationPredicate::Extends
                    && edge.subject == RelationEndpoint::Entity(subject.id)
            })
            .collect::<Vec<_>>();
        assert_eq!(edges.len(), usize::from(resolved));
        if let [edge] = edges.as_slice() {
            assert_eq!(edge.object, RelationEndpoint::Entity(base.id));
            assert_eq!(edge.evidence.source.as_ref().unwrap().span(), geometry);
        }
    }
}

#[test]
fn python_decorated_bases_retain_lexical_origins_without_runtime_inheritance() {
    let main = concat!(
        "from provider import Decorated as Imported\n",
        "def transform(cls):\n",
        "    return cls\n",
        "@transform\n",
        "class Written:\n",
        "    pass\n",
        "class LocalChild(Written):\n",
        "    pass\n",
        "class ImportedChild(Imported):\n",
        "    pass\n",
    );
    let provider = concat!(
        "class Alternative:\n",
        "    pass\n",
        "def replace(cls):\n",
        "    return Alternative\n",
        "@replace\n",
        "class Decorated:\n",
        "    pass\n",
    );
    let fixture = ProjectFixture::new(
        ["main.py", "provider.py"],
        [main, provider],
        SemanticProjectLanguage::Python,
    );
    let output = analyze_with_real_parser(&fixture);
    let document = output.document();
    let file = fixture.sources[0].span().file();
    let module = document
        .entities
        .iter()
        .find(|entity| {
            entity.kind == EntityKind::Module
                && entity.evidence.source.as_ref().unwrap().span().file() == file
        })
        .unwrap();
    for (header, written, target_name) in [
        ("LocalChild(", "Written", "Written"),
        ("ImportedChild(", "Imported", "Decorated"),
    ] {
        let start = main.find(header).unwrap() + header.len();
        let geometry = span(file, start, start + written.len());
        let target = document
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == target_name)
            .unwrap();
        for role in [
            OccurrenceRole::Read,
            OccurrenceRole::Reference,
            OccurrenceRole::InheritanceUse,
        ] {
            let sites = document
                .occurrences
                .iter()
                .filter(|site| site.source.span() == geometry && site.role == role)
                .collect::<Vec<_>>();
            let [site] = sites.as_slice() else {
                panic!("expected one {role:?} for {header}");
            };
            assert_eq!(site.enclosing, Some(module.id));
            if role == OccurrenceRole::InheritanceUse {
                assert!(matches!(site.target, OccurrenceTarget::Unresolved { .. }));
            } else {
                assert_eq!(
                    site.target,
                    OccurrenceTarget::Resolved { symbol: target.id }
                );
            }
        }
    }
    assert!(
        !document
            .relations
            .iter()
            .any(|edge| edge.predicate == RelationPredicate::Extends)
    );
}

#[test]
fn java_generic_bounds_do_not_replace_the_declared_base() {
    let source = concat!(
        "class Constraint {}\n",
        "class Parent {}\n",
        "class Child<T extends Constraint> extends Parent {}\n",
    );
    let fixture = ProjectFixture::new(["Main.java"], [source], SemanticProjectLanguage::Java);
    let output = analyze_with_real_parser(&fixture);
    let entities = &output.document().entities;
    let child = entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Child")
        .expect("child class is indexed");
    let parent = entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Parent")
        .expect("parent class is indexed");
    let inheritance = output
        .document()
        .relations
        .iter()
        .filter(|relation| relation.predicate == RelationPredicate::Extends)
        .collect::<Vec<_>>();
    assert_eq!(inheritance.len(), 1);
    assert_eq!(
        inheritance[0].subject,
        rootlight_ir::RelationEndpoint::Entity(child.id)
    );
    assert_eq!(
        inheritance[0].object,
        rootlight_ir::RelationEndpoint::Entity(parent.id)
    );
}

#[test]
fn object_shaped_generic_bounds_do_not_hide_a_later_base_class() {
    let source = "class Parent {}\nclass Child<T extends { value: number }> extends Parent {}\n";
    let fixture = ProjectFixture::new(["main.ts"], [source], SemanticProjectLanguage::TypeScript);
    let output = analyze_with_real_parser(&fixture);
    let entities = &output.document().entities;
    let child = entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Child")
        .expect("child class is indexed");
    let parent = entities
        .iter()
        .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Parent")
        .expect("parent class is indexed");
    assert!(output.document().relations.iter().any(|relation| {
        relation.subject == rootlight_ir::RelationEndpoint::Entity(child.id)
            && relation.predicate == RelationPredicate::Extends
            && relation.object == rootlight_ir::RelationEndpoint::Entity(parent.id)
    }));
}

#[test]
fn javascript_inheritance_requires_an_exported_base() {
    for (provider_source, exported) in [("class Base {}", false), ("export class Base {}", true)] {
        let fixture = ProjectFixture::new(
            ["main.js", "provider.js"],
            [
                "import {Base} from './provider'; class Child extends Base {}",
                provider_source,
            ],
            SemanticProjectLanguage::JavaScript,
        );
        let output = analyze_with_real_parser(&fixture);
        let child = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Child")
            .expect("child class is indexed");
        let provider = output
            .document()
            .entities
            .iter()
            .find(|entity| entity.kind == EntityKind::Class && entity.canonical_name == "Base")
            .expect("provider class is indexed");
        let bound = output.document().relations.iter().any(|relation| {
            relation.subject == rootlight_ir::RelationEndpoint::Entity(child.id)
                && relation.predicate == RelationPredicate::Extends
                && relation.object == rootlight_ir::RelationEndpoint::Entity(provider.id)
        });
        assert_eq!(bound, exported, "{provider_source}");
    }
}
