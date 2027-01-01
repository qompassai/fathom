# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## get_data_type_size

```json
{
 "name": "get_data_type_size",
 "description": "Length Ghidra records for one named data type (name or /category/path)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "name",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## get_enum_values

```json
{
 "name": "get_enum_values",
 "description": "Names and values of one enum data type",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "name",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## get_struct_layout

```json
{
 "name": "get_struct_layout",
 "description": "Defined components of a structure or union, with undefined regions",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "name",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## get_type_size

```json
{
 "name": "get_type_size",
 "description": "Size a type expression denotes ('char *', 'uint[16]'), derived by a stated grammar",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "type": {
    "type": "string"
   }
  },
  "required": [
   "target",
   "type"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## get_valid_data_types

```json
{
 "name": "get_valid_data_types",
 "description": "Built-in and program-defined data type names (paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "limit": {
    "maximum": 5000,
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "minimum": 0,
    "type": "integer"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## list_data_type_categories

```json
{
 "name": "list_data_type_categories",
 "description": "Data type categories with type and subcategory counts (paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "limit": {
    "maximum": 5000,
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "minimum": 0,
    "type": "integer"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## list_data_types

```json
{
 "name": "list_data_types",
 "description": "Program data types, optionally filtered by category or kind (paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "category": {
    "type": "string"
   },
   "kind": {
    "enum": [
     "array",
     "builtin",
     "enum",
     "function_definition",
     "other",
     "pointer",
     "structure",
     "typedef",
     "union"
    ],
    "type": "string"
   },
   "limit": {
    "maximum": 5000,
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "minimum": 0,
    "type": "integer"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## search_data_types

```json
{
 "name": "search_data_types",
 "description": "Case-insensitive substring search over data type paths (paged)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "limit": {
    "maximum": 5000,
    "minimum": 1,
    "type": "integer"
   },
   "offset": {
    "minimum": 0,
    "type": "integer"
   },
   "query": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "query",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## validate_data_type

```json
{
 "name": "validate_data_type",
 "description": "Whether a type expression parses and resolves, with the reason if not",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "type": {
    "type": "string"
   }
  },
  "required": [
   "target",
   "type"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```

## validate_data_type_exists

```json
{
 "name": "validate_data_type_exists",
 "description": "Whether a data type name exists in the program or Ghidra's built-ins",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "name",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": true,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "read",
   "provider": "ghidra"
  }
 }
}
```
