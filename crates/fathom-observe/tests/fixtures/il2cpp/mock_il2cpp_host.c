// fathom_il2cpp_mock_host: the seat fixture for the
// IL2CPP backend gates (lane L5). An estate-written C
// program that exports the public il2cpp_* surface — the
// exact functions the collector resolves — over planted
// metadata and planted live objects mirroring the shared
// fixture types (Fathom.Fixture: NestedStats,
// PlayerEntity, GameRegistry). The collector cannot tell
// this host from a real IL2CPP player: it speaks only to
// exported symbols. The real-player exercise is the
// Unity fixture in this seat (build licence permitting).
//
// The planted layout follows the shipped IL2CPP
// internals: an object's first word is its class; the
// object header is 16 bytes (class + monitor);
// MethodInfo's first field is methodPointer.
//
// Build (the lane's gate does it):
//   cc -O1 -Wl,--export-dynamic mock_il2cpp_host.c -o fathom_il2cpp_mock_host
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct MockClass MockClass;
typedef struct MockType {
    const char *name;
    MockClass *klass;
} MockType;
typedef struct MockField {
    const char *name;
    MockType *type;
    size_t offset;
    int flags;
} MockField;
typedef struct MockMethod {
    void *methodPointer; // first field, per il2cpp-class-internals.h
    const char *name;
    uint32_t params;
    MockType *ret;
} MockMethod;
struct MockClass {
    const char *name;
    const char *ns;
    MockField *fields;
    int field_count;
    MockMethod *methods;
    int method_count;
    MockClass *parent;
};
typedef struct MockImage {
    const char *name;
    MockClass **classes;
    int class_count;
} MockImage;
typedef struct MockAssembly {
    MockImage *image;
} MockAssembly;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------
static MockType t_void = { "System.Void", NULL };
static MockType t_i32 = { "System.Int32", NULL };
static MockType t_i64 = { "System.Int64", NULL };
static MockType t_f32 = { "System.Single", NULL };
static MockType t_f64 = { "System.Double", NULL };
static MockType t_string = { "System.String", NULL };
static MockType t_stats = { "Fathom.Fixture.NestedStats", NULL };
static MockType t_entity = { "Fathom.Fixture.PlayerEntity", NULL };
static MockType t_list = { "System.Collections.Generic.List`1[[Fathom.Fixture.PlayerEntity, Assembly-CSharp]]", NULL };
static MockType t_entity_array = { "Fathom.Fixture.PlayerEntity[]", NULL };
static MockType t_char = { "System.Char", NULL };

// ---------------------------------------------------------------------------
// Method bodies (their addresses are the methodPointers)
// ---------------------------------------------------------------------------
static void m_noop(void) {}
static void m_heal(void) {}
static int m_get_health(void) { return 0; }
static long m_reveal(void) { return 0; }
static void m_register(void) {}
static int m_count(void) { return 3; }
static void m_ctor(void) {}

// ---------------------------------------------------------------------------
// Classes
// ---------------------------------------------------------------------------
static MockClass class_object, class_string, class_list;
static MockClass class_stats, class_entity, class_registry;
// Primitive classes exist only so il2cpp_class_from_type
// and il2cpp_class_value_size behave as the real runtime's
// do; they are registered in no image.
static MockClass class_i32 = { "Int32", "System", NULL, 0, NULL, 0, NULL };
static MockClass class_i64 = { "Int64", "System", NULL, 0, NULL, 0, NULL };
static MockClass class_f32 = { "Single", "System", NULL, 0, NULL, 0, NULL };
static MockClass class_f64 = { "Double", "System", NULL, 0, NULL, 0, NULL };

static MockMethod methods_object[] = {
    { (void *)m_noop, "ToString", 0, &t_string },
};
static MockClass class_object = { "Object", "System", NULL, 0, methods_object, 1, NULL };

static MockField fields_string[] = {
    { "m_stringLength", &t_i32, 16, 0x0001 },
    { "m_firstChar", &t_char, 20, 0x0001 },
};
static MockMethod methods_string[] = {
    { (void *)m_get_health, "get_Length", 0, &t_i32 },
};
static MockClass class_string = { "String", "System", fields_string, 2, methods_string, 1, &class_object };

static MockField fields_list[] = {
    { "_items", &t_entity_array, 16, 0x0001 },
    { "_size", &t_i32, 24, 0x0001 },
};
static MockClass class_list = { "List`1", "System.Collections.Generic", fields_list, 2, NULL, 0, &class_object };

static MockField fields_stats[] = {
    { "Level", &t_i32, 16, 0x0006 },
    { "Ratio", &t_f64, 24, 0x0006 },
};
static MockMethod methods_stats[] = {
    { (void *)m_ctor, ".ctor", 2, &t_void },
};
static MockClass class_stats = { "NestedStats", "Fathom.Fixture", fields_stats, 2, methods_stats, 1, &class_object };

static MockField fields_entity[] = {
    { "Health", &t_i32, 16, 0x0006 },
    { "Speed", &t_f32, 20, 0x0006 },
    { "Name", &t_string, 24, 0x0006 },
    { "Stats", &t_stats, 32, 0x0006 },
    { "_secretToken", &t_i64, 40, 0x0001 },
    { "TotalSpawned", &t_i32, 0, 0x0016 },
};
static MockMethod methods_entity[] = {
    { (void *)m_ctor, ".ctor", 4, &t_void },
    { (void *)m_heal, "Heal", 1, &t_void },
    { (void *)m_get_health, "GetHealth", 0, &t_i32 },
    { (void *)m_reveal, "RevealToken", 0, &t_i64 },
};
static MockClass class_entity = { "PlayerEntity", "Fathom.Fixture", fields_entity, 6, methods_entity, 4, &class_object };

static MockField fields_registry[] = {
    { "All", &t_list, 0, 0x0016 },
    { "Current", &t_entity, 8, 0x0016 },
};
static MockMethod methods_registry[] = {
    { (void *)m_register, "Register", 1, &t_void },
    { (void *)m_count, "Count", 0, &t_i32 },
};
static MockClass class_registry = { "GameRegistry", "Fathom.Fixture", fields_registry, 2, methods_registry, 2, &class_object };

static MockClass *classes_mscorlib[] = { &class_object, &class_string, &class_list };
static MockClass *classes_csharp[] = { &class_stats, &class_entity, &class_registry };
static MockImage image_mscorlib = { "mscorlib", classes_mscorlib, 3 };
static MockImage image_csharp = { "Assembly-CSharp", classes_csharp, 3 };
static MockAssembly asm_mscorlib = { &image_mscorlib };
static MockAssembly asm_csharp = { &image_csharp };
static MockAssembly *all_assemblies[] = { &asm_mscorlib, &asm_csharp };

// ---------------------------------------------------------------------------
// Live objects
// ---------------------------------------------------------------------------
typedef struct {
    MockClass *klass;
    void *monitor;
    int32_t length;
    uint16_t chars[16];
} StringObj;
typedef struct {
    MockClass *klass;
    void *monitor;
    int32_t level;
    double ratio;
} StatsObj;
typedef struct {
    MockClass *klass;
    void *monitor;
    int32_t health;
    float speed;
    StringObj *name;
    StatsObj *stats;
    int64_t token;
} EntityObj;
typedef struct {
    MockClass *klass;
    void *monitor;
    void *bounds;
    uintptr_t length;
    void *elements[3];
} ArrayObj;
typedef struct {
    MockClass *klass;
    void *monitor;
    ArrayObj *items;
    int32_t size;
    int32_t version;
} ListObj;

static StringObj str_alpha, str_bravo, str_charlie;
static StatsObj stats_a, stats_b, stats_c;
static EntityObj ent_a, ent_b, ent_c;
static ArrayObj registry_items;
static ListObj registry_all;
static void *live_objects[16];
static int live_count = 0;

static StringObj make_string(const char *text) {
    StringObj s;
    memset(&s, 0, sizeof s);
    s.klass = &class_string;
    s.length = (int32_t)strlen(text);
    for (int32_t i = 0; i < s.length; i++) s.chars[i] = (uint16_t)text[i];
    return s;
}

static void build_objects(void) {
    t_string.klass = &class_string;
    t_stats.klass = &class_stats;
    t_entity.klass = &class_entity;
    t_list.klass = &class_list;
    t_i32.klass = &class_i32;
    t_i64.klass = &class_i64;
    t_f32.klass = &class_f32;
    t_f64.klass = &class_f64;

    str_alpha = make_string("alpha");
    str_bravo = make_string("bravo");
    str_charlie = make_string("charlie");

    stats_a = (StatsObj){ &class_stats, NULL, 10, 0.75 };
    stats_b = (StatsObj){ &class_stats, NULL, 20, 1.25 };
    stats_c = (StatsObj){ &class_stats, NULL, 30, 1.75 };

    ent_a = (EntityObj){ &class_entity, NULL, 100, 1.5f, &str_alpha, &stats_a, 111111111111L };
    ent_b = (EntityObj){ &class_entity, NULL, 205, 2.5f, &str_bravo, &stats_b, 222222222222L };
    ent_c = (EntityObj){ &class_entity, NULL, 300, 3.5f, &str_charlie, &stats_c, 333333333333L };

    registry_items = (ArrayObj){ &class_list, NULL, NULL, 3, { &ent_a, &ent_b, &ent_c } };
    registry_all = (ListObj){ &class_list, NULL, &registry_items, 3, 3 };

    live_objects[live_count++] = &str_alpha;
    live_objects[live_count++] = &str_bravo;
    live_objects[live_count++] = &str_charlie;
    live_objects[live_count++] = &stats_a;
    live_objects[live_count++] = &stats_b;
    live_objects[live_count++] = &stats_c;
    live_objects[live_count++] = &ent_a;
    live_objects[live_count++] = &ent_b;
    live_objects[live_count++] = &ent_c;
    live_objects[live_count++] = &registry_items;
    live_objects[live_count++] = &registry_all;
}

// ---------------------------------------------------------------------------
// The il2cpp_* surface
// ---------------------------------------------------------------------------
void *il2cpp_domain_get(void) { return (void *)1; }
void *il2cpp_thread_attach(void *domain) { (void)domain; return (void *)1; }

const void **il2cpp_domain_get_assemblies(const void *domain, size_t *size) {
    (void)domain;
    *size = 2;
    return (const void **)all_assemblies;
}
const void *il2cpp_assembly_get_image(const void *assembly) {
    return ((const MockAssembly *)assembly)->image;
}
const char *il2cpp_image_get_name(const void *image) { return ((const MockImage *)image)->name; }
size_t il2cpp_image_get_class_count(const void *image) {
    return (size_t)((const MockImage *)image)->class_count;
}
const void *il2cpp_image_get_class(const void *image, size_t index) {
    return ((const MockImage *)image)->classes[index];
}
const char *il2cpp_class_get_name(void *klass) { return ((MockClass *)klass)->name; }
const char *il2cpp_class_get_namespace(void *klass) { return ((MockClass *)klass)->ns; }
void *il2cpp_class_get_parent(void *klass) { return ((MockClass *)klass)->parent; }

void *il2cpp_class_get_fields(void *klass, void **iter) {
    MockClass *k = (MockClass *)klass;
    uintptr_t i = (uintptr_t)*iter;
    if (i >= (uintptr_t)k->field_count) return NULL;
    *iter = (void *)(i + 1);
    return &k->fields[i];
}
const void *il2cpp_class_get_methods(void *klass, void **iter) {
    MockClass *k = (MockClass *)klass;
    uintptr_t i = (uintptr_t)*iter;
    if (i >= (uintptr_t)k->method_count) return NULL;
    *iter = (void *)(i + 1);
    return &k->methods[i];
}
void *il2cpp_class_from_name(const void *image, const char *ns, const char *name) {
    const MockImage *img = (const MockImage *)image;
    for (int i = 0; i < img->class_count; i++) {
        MockClass *k = img->classes[i];
        if (strcmp(k->name, name) == 0 && strcmp(k->ns, ns) == 0) return k;
    }
    return NULL;
}
void *il2cpp_class_from_type(const void *type) { return ((const MockType *)type)->klass; }
static char mock_statics_block[64];
void *il2cpp_class_get_static_field_data(const void *klass) {
    // Every planted class has materialized statics
    // (values are synthesized by
    // il2cpp_field_static_get_value); the pointer is
    // only ever null-checked by the collector.
    (void)klass;
    return mock_statics_block;
}
int il2cpp_class_is_valuetype(const void *klass) {
    return klass == &class_i32 || klass == &class_i64 || klass == &class_f32 || klass == &class_f64;
}
static MockClass class_array = { "Array", "System", NULL, 0, NULL, 0, &class_object };
void *il2cpp_array_class_get(void *element_class, uint32_t rank) {
    (void)element_class;
    (void)rank;
    return &class_array;
}
int il2cpp_class_is_assignable_from(void *klass, void *oklass) {
    for (MockClass *k = (MockClass *)oklass; k; k = k->parent) {
        if (k == (MockClass *)klass) return 1;
    }
    return 0;
}
int32_t il2cpp_class_value_size(void *klass, uint32_t *align) {
    if (align) *align = 8;
    if (klass == &class_i32) return 4;
    if (klass == &class_i64) return 8;
    if (klass == &class_f32) return 4;
    if (klass == &class_f64) return 8;
    return 8; // reference types: the value is one pointer
}
const char *il2cpp_field_get_name(void *field) { return ((MockField *)field)->name; }
const void *il2cpp_field_get_type(void *field) { return ((MockField *)field)->type; }
size_t il2cpp_field_get_offset(void *field) { return ((MockField *)field)->offset; }
int il2cpp_field_get_flags(void *field) { return ((MockField *)field)->flags; }
void il2cpp_field_static_get_value(void *field, void *value) {
    MockField *f = (MockField *)field;
    if (strcmp(f->name, "TotalSpawned") == 0) {
        *(int32_t *)value = 3;
    } else if (strcmp(f->name, "All") == 0) {
        *(void **)value = &registry_all;
    } else if (strcmp(f->name, "Current") == 0) {
        *(void **)value = &ent_c;
    } else {
        memset(value, 0, 8);
    }
}
char *il2cpp_type_get_name(const void *type) {
    return strdup(((const MockType *)type)->name);
}
void il2cpp_free(void *ptr) { free(ptr); }
const char *il2cpp_method_get_name(const void *method) { return ((const MockMethod *)method)->name; }
uint32_t il2cpp_method_get_param_count(const void *method) { return ((const MockMethod *)method)->params; }
const void *il2cpp_method_get_return_type(const void *method) { return ((const MockMethod *)method)->ret; }

// ---------------------------------------------------------------------------
// Liveness (the 6000-series public shape)
// ---------------------------------------------------------------------------
typedef void (*RegisterCallback)(void **objects, int size, void *userdata);
typedef struct {
    void *filter;
    RegisterCallback callback;
    void *userdata;
} LivenessState;

void *il2cpp_unity_liveness_allocate_struct(void *filter, int max_count,
                                            RegisterCallback callback, void *userdata,
                                            void *reallocate) {
    (void)max_count;
    (void)reallocate;
    LivenessState *state = (LivenessState *)malloc(sizeof(LivenessState));
    state->filter = filter;
    state->callback = callback;
    state->userdata = userdata;
    return state;
}
void il2cpp_unity_liveness_calculation_from_statics(void *state_ptr) {
    LivenessState *state = (LivenessState *)state_ptr;
    void *matched[16];
    int n = 0;
    for (int i = 0; i < live_count; i++) {
        MockClass *klass = *(MockClass **)live_objects[i];
        if (state->filter == NULL || klass == (MockClass *)state->filter) {
            matched[n++] = live_objects[i];
        }
    }
    if (n > 0) state->callback(matched, n, state->userdata);
}
void il2cpp_unity_liveness_calculation_from_root(void *root, void *state_ptr) {
    LivenessState *state = (LivenessState *)state_ptr;
    // Model the real contract: the root itself is not
    // reported; the objects reachable from it are,
    // filtered to the state's class. The fixture's
    // graph is planted, so reachability is planted
    // too: registry -> items array -> entities;
    // entity -> name string and stats.
    void *reached[8];
    int n = 0;
    if (root == &registry_all) {
        reached[n++] = &registry_items;
        reached[n++] = &ent_a;
        reached[n++] = &ent_b;
        reached[n++] = &ent_c;
    } else if (root == &registry_items) {
        reached[n++] = &ent_a;
        reached[n++] = &ent_b;
        reached[n++] = &ent_c;
    } else if (root == &ent_a) {
        reached[n++] = &str_alpha;
        reached[n++] = &stats_a;
    } else if (root == &ent_b) {
        reached[n++] = &str_bravo;
        reached[n++] = &stats_b;
    } else if (root == &ent_c) {
        reached[n++] = &str_charlie;
        reached[n++] = &stats_c;
    }
    void *matched[8];
    int m = 0;
    for (int i = 0; i < n; i++) {
        MockClass *klass = *(MockClass **)reached[i];
        if (state->filter == NULL || klass == (MockClass *)state->filter) {
            matched[m++] = reached[i];
        }
    }
    if (m > 0) state->callback(matched, m, state->userdata);
}
void il2cpp_unity_liveness_finalize(void *state) { (void)state; }
void il2cpp_unity_liveness_free_struct(void *state) { free(state); }

// ---------------------------------------------------------------------------
int main(void) {
    build_objects();
    printf("FATHOM_FIXTURE_READY entities=3\n");
    fflush(stdout);
    for (;;) pause();
    return 0;
}
