# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## create_function

```json
{
 "name": "create_function",
 "description": "Create a function at an address (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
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
   "address",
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

## create_function_signature

```json
{
 "name": "create_function_signature",
 "description": "Create a function-signature data type from a prototype (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "name": {
    "type": "string"
   },
   "prototype": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "name",
   "prototype",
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

## delete_function

```json
{
 "name": "delete_function",
 "description": "Delete the function at an address (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "address",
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

## find_next_undefined_function

```json
{
 "name": "find_next_undefined_function",
 "description": "Next instructions (at or after 'start') that no function body covers",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "start": {
    "type": "string"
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

## rename_function

```json
{
 "name": "rename_function",
 "description": "Rename a function by its address (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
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
   "address",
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

## rename_function_by_address

```json
{
 "name": "rename_function_by_address",
 "description": "Rename the function at an address (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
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
   "address",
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

## rename_global_variable

```json
{
 "name": "rename_global_variable",
 "description": "Rename the global symbol at an address (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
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
   "address",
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

## rename_variable

```json
{
 "name": "rename_variable",
 "description": "Rename a function variable (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "function": {
    "type": "string"
   },
   "new_name": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "variable": {
    "type": "string"
   }
  },
  "required": [
   "function",
   "new_name",
   "target",
   "variable"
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

## set_decompiler_variable_type

```json
{
 "name": "set_decompiler_variable_type",
 "description": "Set a decompiler variable's type (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "function": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "type": {
    "type": "string"
   },
   "variable": {
    "type": "string"
   }
  },
  "required": [
   "function",
   "target",
   "type",
   "variable"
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

## set_function_no_return

```json
{
 "name": "set_function_no_return",
 "description": "Mark a function as no-return (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "address",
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

## set_function_prototype

```json
{
 "name": "set_function_prototype",
 "description": "Set a function's prototype from a C signature (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
    "type": "string"
   },
   "prototype": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "address",
   "prototype",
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

## set_local_variable_type

```json
{
 "name": "set_local_variable_type",
 "description": "Set a local variable's type (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "function": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   },
   "type": {
    "type": "string"
   },
   "variable": {
    "type": "string"
   }
  },
  "required": [
   "function",
   "target",
   "type",
   "variable"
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

## set_parameter_type

```json
{
 "name": "set_parameter_type",
 "description": "Set one parameter's type by index (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "function": {
    "type": "string"
   },
   "index": {
    "minimum": 0,
    "type": "integer"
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
   "function",
   "index",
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

## validate_function_prototype

```json
{
 "name": "validate_function_prototype",
 "description": "Whether a C prototype's return and parameter types resolve in the program",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "prototype": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "prototype",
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
