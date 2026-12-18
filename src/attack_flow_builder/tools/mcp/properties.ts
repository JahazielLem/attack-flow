import {
    ColorProperty, DateProperty, DictionaryProperty, EnumProperty, FloatProperty, IntProperty,
    ListProperty, MultiSelectProperty, Property, StringProperty, TupleProperty
} from "@OpenChart/DiagramModel";
import type { JsonValue } from "@OpenChart/DiagramModel";
import { populateProperties } from "@/assets/scripts/StixToAttackFlow/PopulateBlockProperties";
import type { StixObject } from "@/assets/scripts/StixToAttackFlow/StixTypes";

export type PropertyValues = Record<string, unknown>;

/** Properties that aren't set by name: TTPs have their own fields; tags need canvas tag IDs. */
export const RESERVED_PROPERTIES = new Set(["ttp", "tags", "ttp_frameworks", "created"]);

/** The longest option list to include in a description. */
const MAX_LISTED_OPTIONS = 40;

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Describes the JSON value that a property accepts. */
export function describeProperty(property: Property): unknown {
    if (property instanceof DateProperty) { return "ISO 8601 date-time"; }
    if (property instanceof IntProperty) { return "integer"; }
    if (property instanceof FloatProperty) { return "number"; }
    if (property instanceof EnumProperty) { return { one_of: [...property.options.value.keys()] }; }
    if (property instanceof MultiSelectProperty) { return { any_of: [...property.options.value.keys()] }; }
    if (property instanceof ListProperty) { return [describeProperty(property.template)]; }
    if (property instanceof DictionaryProperty) {
        return Object.fromEntries(
            [...property.value]
                .filter(([key]) => !RESERVED_PROPERTIES.has(key))
                .map(([key, child]) => [key, describeProperty(child)])
        );
    }
    if (property instanceof StringProperty && property.options) {
        const options = [...property.options.value.keys()];
        return options.length && options.length <= MAX_LISTED_OPTIONS
            ? { string_suggestions: options } : "string";
    }
    return "string";
}

/**
 * Checks that a value fits a property. The STIX importer skips what it doesn't
 * recognize, which would silently drop data written by an assistant.
 */
function checkValue(property: Property, value: unknown, path: string): void {
    const fail = (expected: string): never => {
        throw new Error(`Invalid value for '${path}': expected ${expected}, got ${JSON.stringify(value)}.`);
    };
    if (property instanceof DateProperty) {
        if (typeof value !== "string" || Number.isNaN(Date.parse(value))) { fail("an ISO 8601 date-time"); }
    } else if (property instanceof IntProperty) {
        if (!Number.isInteger(value)) { fail("an integer"); }
    } else if (property instanceof FloatProperty) {
        if (typeof value !== "number" || !Number.isFinite(value)) { fail("a number"); }
    } else if (property instanceof EnumProperty) {
        if (!property.options.value.has(String(value))) {
            fail(`one of ${[...property.options.value.keys()].join(", ")}`);
        }
    } else if (property instanceof MultiSelectProperty) {
        const options = property.options.value;
        if (!Array.isArray(value) || value.some(v => typeof v !== "string" || (options.size && !options.has(v)))) {
            fail(`an array of: ${[...options.keys()].join(", ") || "strings"}`);
        }
    } else if (property instanceof ListProperty) {
        if (!Array.isArray(value)) { return fail("an array"); }
        value.forEach((item, i) => checkValue(property.template, item, `${path}[${i}]`));
    } else if (property instanceof DictionaryProperty || property instanceof TupleProperty) {
        if (!isRecord(value)) { return fail("an object"); }
        checkKeys(property, value, path);
    } else if (property instanceof StringProperty || property instanceof ColorProperty) {
        if (typeof value !== "string") { fail("a string"); }
    }
}

function checkKeys(dictionary: DictionaryProperty, values: PropertyValues, path: string): void {
    for (const [key, value] of Object.entries(values)) {
        const property = RESERVED_PROPERTIES.has(key) ? undefined : dictionary.value.get(key);
        if (!property) {
            const valid = [...dictionary.value.keys()].filter(k => !RESERVED_PROPERTIES.has(k));
            throw new Error(`${path} has no property '${key}'. Valid properties: ${valid.join(", ")}.`);
        }
        if (!property.isEditable) {
            throw new Error(`'${path}.${key}' is read-only.`);
        }
        if (value !== null) {
            checkValue(property, value, `${path}.${key}`);
        }
    }
}

/** Empties a property. */
function clear(property: Property): void {
    if (property instanceof ListProperty) {
        for (const id of [...property.value.keys()]) { property.removeProperty(id); }
    } else if (property instanceof DictionaryProperty) {
        property.value.forEach(clear);
    } else {
        (property as StringProperty).setValue(null);
    }
}

/**
 * Sets properties by name. Each given property is replaced as a whole; `null`
 * clears it. Nothing is changed if any of the values are invalid.
 */
export function setProperties(root: DictionaryProperty, values: PropertyValues, path: string): void {
    checkKeys(root, values, path);
    for (const key of Object.keys(values)) {
        clear(root.value.get(key)!);
    }
    populateProperties(values as unknown as StixObject, root);
}

/** Returns a property's value in the same form that {@link setProperties} accepts. */
export function readProperty(property: Property): unknown {
    if (property instanceof DateProperty) { return property.toUtcIso(); }
    if (property instanceof MultiSelectProperty) { return [...property.values]; }
    if (property instanceof ListProperty) { return [...property.value.values()].map(readProperty); }
    if (property instanceof DictionaryProperty) { return readProperties(property); }
    return property.toJson() as JsonValue;
}

/** Returns the defined properties of a dictionary. */
export function readProperties(dictionary: DictionaryProperty): PropertyValues {
    const values: PropertyValues = {};
    for (const [key, property] of dictionary.value) {
        if (!RESERVED_PROPERTIES.has(key) && property.isDefined()) {
            values[key] = readProperty(property);
        }
    }
    return values;
}
