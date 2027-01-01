# Live schema — fathom 0.9.9 (tools/list, 2026-12-19)

Mechanical extract from the live census dump (`sources/tools-live.json` in the fathom-skill-layer record). Regenerate on any version change; never hand-edit.

## add_function_tag

```json
{
 "name": "add_function_tag",
 "description": "Add a tag to a function (Execute; transactional G2 mutation path)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
    "type": "string"
   },
   "tag": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "address",
   "tag",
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

## batch_add_function_tags

```json
{
 "name": "batch_add_function_tags",
 "description": "Add tags to functions in one atomic batch (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "entries": {
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "entries",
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

## batch_remove_function_tags

```json
{
 "name": "batch_remove_function_tags",
 "description": "Remove function tags in one atomic batch (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "entries": {
    "items": {
     "type": "object"
    },
    "type": "array"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "entries",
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

## create_function_tag

```json
{
 "name": "create_function_tag",
 "description": "Create a function tag, optionally with a comment (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "comment": {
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

## get_function_tags

```json
{
 "name": "get_function_tags",
 "description": "Function tags applied to one function",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "function": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "function",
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

## list_function_tags

```json
{
 "name": "list_function_tags",
 "description": "Function tags defined in the program, with use counts (paged)",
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

## remove_function_tag

```json
{
 "name": "remove_function_tag",
 "description": "Remove a tag from a function (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "address": {
    "type": "string"
   },
   "tag": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "address",
   "tag",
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

## search_functions_by_tag

```json
{
 "name": "search_functions_by_tag",
 "description": "Functions carrying one tag (exact, case-sensitive; paged)",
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
   "tag": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "tag",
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

## set_function_tag_comment

```json
{
 "name": "set_function_tag_comment",
 "description": "Set a function tag's comment (Execute; G2)",
 "inputSchema": {
  "additionalProperties": false,
  "properties": {
   "comment": {
    "type": "string"
   },
   "tag": {
    "type": "string"
   },
   "target": {
    "description": "Path under a configured target root",
    "type": "string"
   }
  },
  "required": [
   "comment",
   "tag",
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
