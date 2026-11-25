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
