//! A JSON Schema checker for structured output.
//!
//! This is a small checker written for this crate, not a full JSON Schema
//! implementation. It supports the keywords listed in [`SUPPORTED`]. A schema
//! that uses any other assertion keyword is refused by [`check_schema`] before
//! a request is sent, so a keyword is never skipped without anyone being told.
//! `format` and the other annotation keywords are read as annotations: they
//! assert nothing here.

use serde_json::Value;

/// Assertion keywords this checker enforces.
pub const SUPPORTED: [&str; 24] = [
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minProperties",
    "maxProperties",
    "anyOf",
    "oneOf",
    "allOf",
    "not",
    "$ref",
];

/// Keywords that describe and assert nothing here.
const ANNOTATIONS: [&str; 11] = [
    "$schema",
    "$id",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "format",
];

/// Containers of named schemas that are not themselves keywords.
const DEFINITIONS: [&str; 2] = ["$defs", "definitions"];

const MAX_DEPTH: usize = 48;

/// Whether `schema` uses only what [`validate`] can enforce. The error names
/// the first keyword that is not supported, and where it is.
pub fn check_schema(schema: &Value) -> Result<(), String> {
    if !schema.is_object() && !schema.is_boolean() {
        return Err("a response schema must be a JSON object".into());
    }
    check_node(schema, schema, "#", 0)
}

fn check_node(root: &Value, node: &Value, path: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("schema nests deeper than {MAX_DEPTH} levels at {path}"));
    }
    let Some(object) = node.as_object() else {
        return if node.is_boolean() {
            Ok(())
        } else {
            Err(format!("{path} is not a schema (an object or a boolean)"))
        };
    };
    for (keyword, value) in object {
        let here = format!("{path}/{keyword}");
        match keyword.as_str() {
            key if ANNOTATIONS.contains(&key) => {}
            "type" | "enum" | "const" | "required" | "minItems" | "maxItems" | "uniqueItems"
            | "minLength" | "maxLength" | "minimum" | "maximum" | "exclusiveMinimum"
            | "exclusiveMaximum" | "multipleOf" | "minProperties" | "maxProperties" => {
                check_argument(keyword, value, &here)?;
            }
            "properties" => {
                let properties =
                    value.as_object().ok_or_else(|| format!("{here} must be an object"))?;
                for (name, sub) in properties {
                    check_node(root, sub, &format!("{here}/{name}"), depth + 1)?;
                }
            }
            "additionalProperties" | "items" | "not" => {
                check_node(root, value, &here, depth + 1)?;
            }
            "anyOf" | "oneOf" | "allOf" => {
                let list = value.as_array().ok_or_else(|| format!("{here} must be an array"))?;
                if list.is_empty() {
                    return Err(format!("{here} must not be empty"));
                }
                for (index, sub) in list.iter().enumerate() {
                    check_node(root, sub, &format!("{here}/{index}"), depth + 1)?;
                }
            }
            "$ref" => {
                let target = value.as_str().ok_or_else(|| format!("{here} must be a string"))?;
                resolve(root, target).map_err(|error| format!("{here}: {error}"))?;
            }
            key if DEFINITIONS.contains(&key) => {
                let named =
                    value.as_object().ok_or_else(|| format!("{here} must be an object"))?;
                for (name, sub) in named {
                    check_node(root, sub, &format!("{here}/{name}"), depth + 1)?;
                }
            }
            other => {
                return Err(format!(
                    "the schema uses {other:?} at {path}, which this checker does not enforce, so the reply could not be verified against it (supported: {})",
                    SUPPORTED.join(", ")
                ))
            }
        }
    }
    Ok(())
}

fn check_argument(keyword: &str, value: &Value, path: &str) -> Result<(), String> {
    let ok = match keyword {
        "type" => match value {
            Value::String(name) => known_type(name),
            Value::Array(names) => {
                !names.is_empty() && names.iter().all(|name| name.as_str().is_some_and(known_type))
            }
            _ => false,
        },
        "enum" => value.as_array().is_some_and(|list| !list.is_empty()),
        "const" => true,
        "required" => value.as_array().is_some_and(|names| names.iter().all(Value::is_string)),
        "uniqueItems" => value.is_boolean(),
        "minItems" | "maxItems" | "minLength" | "maxLength" | "minProperties" | "maxProperties" => {
            value.as_u64().is_some()
        }
        "multipleOf" => value.as_f64().is_some_and(|number| number > 0.0),
        _ => value.is_number(),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("{path} has a value that {keyword} does not accept"))
    }
}

fn known_type(name: &str) -> bool {
    matches!(name, "string" | "number" | "integer" | "boolean" | "object" | "array" | "null")
}

fn resolve<'a>(root: &'a Value, reference: &str) -> Result<&'a Value, String> {
    let pointer = reference.strip_prefix('#').ok_or_else(|| {
        format!("only a local reference starting with # is supported, not {reference:?}")
    })?;
    if pointer.is_empty() {
        return Ok(root);
    }
    root.pointer(pointer).ok_or_else(|| format!("{reference:?} points at nothing"))
}

/// The ways `value` does not satisfy `schema`, each with the path of the
/// offending value (`$` is the root). Empty means it is valid. `schema` should
/// have passed [`check_schema`]; one that did not is checked as far as it can be.
#[must_use]
pub fn validate(schema: &Value, value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    walk(schema, schema, value, "$", 0, &mut errors);
    errors
}

fn walk(
    root: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    if depth > MAX_DEPTH {
        out.push(format!("{path}: schema nests too deeply to check"));
        return;
    }
    let object = match schema {
        Value::Bool(true) => return,
        Value::Bool(false) => {
            out.push(format!("{path}: no value is allowed here"));
            return;
        }
        Value::Object(object) => object,
        _ => return,
    };
    if let Some(target) = object.get("$ref").and_then(Value::as_str) {
        match resolve(root, target) {
            Ok(resolved) => walk(root, resolved, value, path, depth + 1, out),
            Err(error) => out.push(format!("{path}: {error}")),
        }
    }
    if let Some(expected) = object.get("type") {
        let names: Vec<&str> = match expected {
            Value::String(name) => vec![name.as_str()],
            Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !names.is_empty() && !names.iter().any(|name| is_type(value, name)) {
            out.push(format!("{path}: expected {}, found {}", names.join(" or "), type_of(value)));
            // The keywords below assume the type, so they would only repeat it.
            return;
        }
    }
    if let Some(options) = object.get("enum").and_then(Value::as_array) {
        if !options.iter().any(|option| same(option, value)) {
            out.push(format!("{path}: {} is not one of the allowed values", short(value)));
        }
    }
    if let Some(expected) = object.get("const") {
        if !same(expected, value) {
            out.push(format!("{path}: must equal {}", short(expected)));
        }
    }
    numbers(object, value, path, out);
    strings(object, value, path, out);
    arrays(root, object, value, path, depth, out);
    objects(root, object, value, path, depth, out);
    combinators(root, object, value, path, depth, out);
}

fn numbers(
    object: &serde_json::Map<String, Value>,
    value: &Value,
    path: &str,
    out: &mut Vec<String>,
) {
    let Some(number) = value.as_f64() else { return };
    let limit = |key: &str| object.get(key).and_then(Value::as_f64);
    if let Some(bound) = limit("minimum").filter(|bound| number < *bound) {
        out.push(format!("{path}: {number} is below the minimum {bound}"));
    }
    if let Some(bound) = limit("maximum").filter(|bound| number > *bound) {
        out.push(format!("{path}: {number} is above the maximum {bound}"));
    }
    if let Some(bound) = limit("exclusiveMinimum").filter(|bound| number <= *bound) {
        out.push(format!("{path}: {number} is not above {bound}"));
    }
    if let Some(bound) = limit("exclusiveMaximum").filter(|bound| number >= *bound) {
        out.push(format!("{path}: {number} is not below {bound}"));
    }
    if let Some(step) = limit("multipleOf") {
        let ratio = number / step;
        if (ratio - ratio.round()).abs() > 1e-9 {
            out.push(format!("{path}: {number} is not a multiple of {step}"));
        }
    }
}

fn strings(
    object: &serde_json::Map<String, Value>,
    value: &Value,
    path: &str,
    out: &mut Vec<String>,
) {
    let Some(text) = value.as_str() else { return };
    let length = text.chars().count() as u64;
    if let Some(bound) =
        object.get("minLength").and_then(Value::as_u64).filter(|bound| length < *bound)
    {
        out.push(format!("{path}: {length} characters is under the minimum length {bound}"));
    }
    if let Some(bound) =
        object.get("maxLength").and_then(Value::as_u64).filter(|bound| length > *bound)
    {
        out.push(format!("{path}: {length} characters is over the maximum length {bound}"));
    }
}

fn arrays(
    root: &Value,
    object: &serde_json::Map<String, Value>,
    value: &Value,
    path: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    let Some(items) = value.as_array() else { return };
    let length = items.len() as u64;
    if let Some(bound) =
        object.get("minItems").and_then(Value::as_u64).filter(|bound| length < *bound)
    {
        out.push(format!("{path}: {length} items is under the minimum {bound}"));
    }
    if let Some(bound) =
        object.get("maxItems").and_then(Value::as_u64).filter(|bound| length > *bound)
    {
        out.push(format!("{path}: {length} items is over the maximum {bound}"));
    }
    if object.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
        let duplicate = items
            .iter()
            .enumerate()
            .find(|(index, item)| items[..*index].iter().any(|earlier| same(earlier, item)));
        if let Some((index, _)) = duplicate {
            out.push(format!("{path}/{index}: repeats an earlier item"));
        }
    }
    if let Some(schema) = object.get("items") {
        for (index, item) in items.iter().enumerate() {
            walk(root, schema, item, &format!("{path}/{index}"), depth + 1, out);
        }
    }
}

fn objects(
    root: &Value,
    object: &serde_json::Map<String, Value>,
    value: &Value,
    path: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    let Some(members) = value.as_object() else { return };
    let count = members.len() as u64;
    if let Some(bound) =
        object.get("minProperties").and_then(Value::as_u64).filter(|bound| count < *bound)
    {
        out.push(format!("{path}: {count} properties is under the minimum {bound}"));
    }
    if let Some(bound) =
        object.get("maxProperties").and_then(Value::as_u64).filter(|bound| count > *bound)
    {
        out.push(format!("{path}: {count} properties is over the maximum {bound}"));
    }
    if let Some(required) = object.get("required").and_then(Value::as_array) {
        for name in required.iter().filter_map(Value::as_str) {
            if !members.contains_key(name) {
                out.push(format!("{path}: the required property {name:?} is missing"));
            }
        }
    }
    let properties = object.get("properties").and_then(Value::as_object);
    for (name, member) in members {
        let child = format!("{path}/{name}");
        match properties.and_then(|properties| properties.get(name)) {
            Some(schema) => walk(root, schema, member, &child, depth + 1, out),
            None => match object.get("additionalProperties") {
                Some(Value::Bool(false)) => {
                    out.push(format!("{path}: the property {name:?} is not allowed"));
                }
                Some(schema) => walk(root, schema, member, &child, depth + 1, out),
                None => {}
            },
        }
    }
}

fn combinators(
    root: &Value,
    object: &serde_json::Map<String, Value>,
    value: &Value,
    path: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    let matches = |schema: &Value| {
        let mut found = Vec::new();
        walk(root, schema, value, path, depth + 1, &mut found);
        found.is_empty()
    };
    if let Some(list) = object.get("allOf").and_then(Value::as_array) {
        for schema in list {
            walk(root, schema, value, path, depth + 1, out);
        }
    }
    if let Some(list) = object.get("anyOf").and_then(Value::as_array) {
        if !list.iter().any(matches) {
            out.push(format!("{path}: matches none of the anyOf alternatives"));
        }
    }
    if let Some(list) = object.get("oneOf").and_then(Value::as_array) {
        let count = list.iter().filter(|schema| matches(schema)).count();
        if count != 1 {
            out.push(format!("{path}: matches {count} of the oneOf alternatives, not exactly one"));
        }
    }
    if let Some(schema) = object.get("not") {
        if matches(schema) {
            out.push(format!("{path}: matches a schema it must not match"));
        }
    }
}

fn is_type(value: &Value, name: &str) -> bool {
    match name {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64()
                || value.is_u64()
                || value.as_f64().is_some_and(|number| number.fract() == 0.0 && number.is_finite())
        }
        _ => false,
    }
}

fn type_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_i64() || number.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Equality that reads 1 and 1.0 as the same number, as JSON Schema does.
fn same(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(key, x)| b.get(key).is_some_and(|y| same(x, y)))
        }
        _ => left == right,
    }
}

fn short(value: &Value) -> String {
    let text = value.to_string();
    if text.chars().count() > 80 {
        format!("{}...", text.chars().take(80).collect::<String>())
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::{check_schema, validate};
    use serde_json::json;

    fn errors(schema: &serde_json::Value, value: &serde_json::Value) -> Vec<String> {
        validate(schema, value)
    }

    #[test]
    fn objects_check_type_required_and_extra_properties() {
        let schema = json!({
            "type": "object",
            "properties": {"name": {"type": "string", "minLength": 2}, "age": {"type": "integer", "minimum": 0}},
            "required": ["name"],
            "additionalProperties": false
        });
        assert!(errors(&schema, &json!({"name": "Al", "age": 3})).is_empty());
        let bad = errors(&schema, &json!({"age": -1, "extra": true, "name": "A"}));
        assert!(bad.iter().any(|e| e.contains("$/age") && e.contains("minimum")), "{bad:?}");
        assert!(bad.iter().any(|e| e.contains("\"extra\" is not allowed")), "{bad:?}");
        assert!(
            bad.iter().any(|e| e.contains("$/name") && e.contains("minimum length")),
            "{bad:?}"
        );
        let missing = errors(&schema, &json!({}));
        assert!(missing[0].contains("\"name\" is missing"), "{missing:?}");
        let wrong = errors(&schema, &json!([1]));
        assert_eq!(wrong, vec!["$: expected object, found array".to_string()]);
    }

    #[test]
    fn integers_accept_whole_floats_and_numbers_do_not_accept_strings() {
        assert!(errors(&json!({"type": "integer"}), &json!(3.0)).is_empty());
        assert!(!errors(&json!({"type": "integer"}), &json!(3.5)).is_empty());
        assert!(!errors(&json!({"type": "number"}), &json!("3")).is_empty());
        assert!(errors(&json!({"type": ["string", "null"]}), &json!(null)).is_empty());
        assert!(!errors(&json!({"multipleOf": 0.5}), &json!(1.2)).is_empty());
        assert!(errors(&json!({"multipleOf": 0.5}), &json!(1.5)).is_empty());
    }

    #[test]
    fn arrays_enums_consts_and_combinators() {
        let list = json!({"type": "array", "items": {"enum": ["a", "b"]}, "minItems": 1, "maxItems": 2, "uniqueItems": true});
        assert!(errors(&list, &json!(["a", "b"])).is_empty());
        assert!(errors(&list, &json!([])).iter().any(|e| e.contains("under the minimum")));
        assert!(errors(&list, &json!(["a", "a"])).iter().any(|e| e.contains("repeats")));
        assert!(errors(&list, &json!(["c"])).iter().any(|e| e.contains("$/0")));
        assert!(!errors(&json!({"const": {"a": 1}}), &json!({"a": 2})).is_empty());
        assert!(errors(&json!({"const": {"a": 1}}), &json!({"a": 1.0})).is_empty());

        let either = json!({"anyOf": [{"type": "string"}, {"type": "integer"}]});
        assert!(errors(&either, &json!(1)).is_empty());
        assert!(!errors(&either, &json!(true)).is_empty());
        let one = json!({"oneOf": [{"type": "number"}, {"type": "integer"}]});
        assert!(!errors(&one, &json!(1)).is_empty(), "1 matches both");
        assert!(errors(&one, &json!(1.5)).is_empty());
        assert!(!errors(&json!({"not": {"type": "null"}}), &json!(null)).is_empty());
        let all = json!({"allOf": [{"type": "object"}, {"required": ["k"]}]});
        assert!(!errors(&all, &json!({})).is_empty());
    }

    #[test]
    fn a_local_ref_is_followed_and_a_loop_is_cut_off() {
        let schema = json!({
            "$defs": {"point": {"type": "object", "properties": {"x": {"type": "integer"}}, "required": ["x"]}},
            "type": "object",
            "properties": {"a": {"$ref": "#/$defs/point"}}
        });
        assert!(check_schema(&schema).is_ok());
        assert!(errors(&schema, &json!({"a": {"x": 1}})).is_empty());
        assert!(errors(&schema, &json!({"a": {"x": "no"}})).iter().any(|e| e.contains("$/a/x")));

        let looping = json!({"$ref": "#"});
        assert!(check_schema(&looping).is_ok());
        assert!(errors(&looping, &json!(1))[0].contains("too deeply"));
        let tree = json!({"type": "object", "properties": {"child": {"$ref": "#"}}});
        assert!(errors(&tree, &json!({"child": {"child": {}}})).is_empty());

        assert!(check_schema(&json!({"$ref": "#/$defs/none"}))
            .unwrap_err()
            .contains("points at nothing"));
        assert!(check_schema(&json!({"$ref": "http://x/y"}))
            .unwrap_err()
            .contains("local reference"));
    }

    #[test]
    fn a_keyword_that_is_not_enforced_is_refused_and_annotations_are_not() {
        for keyword in
            ["pattern", "patternProperties", "if", "prefixItems", "contains", "dependentRequired"]
        {
            let schema =
                json!({"type": "object", "properties": {"a": {"type": "string", (keyword): "x"}}});
            let error = check_schema(&schema).unwrap_err();
            assert!(error.contains(keyword) && error.contains("/properties/a"), "{error}");
        }
        let annotated = json!({"$schema": "x", "title": "t", "description": "d", "format": "uri", "default": 1, "type": "string"});
        assert!(check_schema(&annotated).is_ok());
        // A property that is named like a keyword is a property, not a keyword.
        assert!(check_schema(
            &json!({"type": "object", "properties": {"pattern": {"type": "string"}}})
        )
        .is_ok());
        assert!(check_schema(&json!("string")).is_err());
        assert!(check_schema(&json!({"type": "strng"})).is_err());
        assert!(check_schema(&json!({"anyOf": []})).is_err());
    }
}
