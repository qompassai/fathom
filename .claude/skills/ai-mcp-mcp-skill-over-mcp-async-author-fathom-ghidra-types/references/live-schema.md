# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## add_struct_field

```json
{
 "name": "add_struct_field",
 "description": "Add a field to a structure (Execute; transactional G2 mutation path)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "field": {
    "type": "string"
   },
   "struct": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "type": {
    "type": "string"
   }
  },
  "required": [
   "field",
   "struct",
   "target",
   "type"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## apply_data_type

```json
{
 "name": "apply_data_type",
 "description": "Apply a data type at an address (Execute; transactional G2 mutation path)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "type": {
    "type": "string"
   }
  },
  "required": [
   "address",
   "target",
   "type"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## clone_data_type

```json
{
 "name": "clone_data_type",
 "description": "Clone a data type under a new name (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "new_name": {
    "type": "string"
   },
   "source": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "new_name",
   "source",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## create_array_type

```json
{
 "name": "create_array_type",
 "description": "Create an array data type (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "base_type": {
    "type": "string"
   },
   "count": {
    "minimum": 1,
    "type": "integer"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "base_type",
   "count",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## create_data_type_category

```json
{
 "name": "create_data_type_category",
 "description": "Create a data type category path (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "path": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "path",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## create_enum

```json
{
 "name": "create_enum",
 "description": "Create an enum data type from name/value pairs (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "values": {
    "items": {
     "type": "object"
    },
    "type": "array"
   }
  },
  "required": [
   "name",
   "target",
   "values"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## create_pointer_type

```json
{
 "name": "create_pointer_type",
 "description": "Create a pointer data type (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "base_type": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "base_type",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## create_struct

```json
{
 "name": "create_struct",
 "description": "Create a structure from name/type fields (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "fields": {
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "fields",
   "name",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## create_typedef

```json
{
 "name": "create_typedef",
 "description": "Create a typedef over a base type (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "base_type": {
    "type": "string"
   },
   "name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "base_type",
   "name",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## create_union

```json
{
 "name": "create_union",
 "description": "Create a union from name/type fields (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "fields": {
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "fields",
   "name",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## delete_data_type

```json
{
 "name": "delete_data_type",
 "description": "Delete a program data type (Execute; G2)",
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
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## modify_struct_field

```json
{
 "name": "modify_struct_field",
 "description": "Change one structure field's type (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "field": {
    "type": "string"
   },
   "new_type": {
    "type": "string"
   },
   "struct": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "field",
   "new_type",
   "struct",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## move_data_type_to_category

```json
{
 "name": "move_data_type_to_category",
 "description": "Move a data type into a category (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "category": {
    "type": "string"
   },
   "name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "category",
   "name",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## remove_struct_field

```json
{
 "name": "remove_struct_field",
 "description": "Remove one structure field (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "field": {
    "type": "string"
   },
   "struct": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "field",
   "struct",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```

## rename_data_type

```json
{
 "name": "rename_data_type",
 "description": "Rename a data type (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "name": {
    "type": "string"
   },
   "new_name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "name",
   "new_name",
   "target"
  ],
  "type": "object"
 },
 "annotations": {
  "readOnlyHint": false,
  "destructiveHint": false,
  "openWorldHint": false
 },
 "_meta": {
  "fathom": {
   "availability": {
    "status": "available"
   },
   "class": "execute",
   "provider": "ghidra"
  }
 }
}
```
