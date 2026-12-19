// fathom_mono_fixture_host: the seat fixture host for the
// Mono backend gates (lane L5). A small estate-written
// native host that embeds the system Mono runtime, opens
// the fixture assembly named on its command line, and
// runs its entry point — the same shape as a real
// Mono-embedded title, so the seat binds THIS binary's
// bytes and the collector speaks to the libmono it loads.
//
// Build (the lane's gate does it):
//   cc host.c -o fathom_mono_fixture_host $(pkg-config --cflags --libs mono-2)
#include <mono/jit/jit.h>
#include <mono/metadata/assembly.h>
#include <stdio.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: fathom_mono_fixture_host <fixture-assembly>\n");
        return 2;
    }
    MonoDomain *domain = mono_jit_init("FathomMonoFixture");
    if (!domain) {
        fprintf(stderr, "mono_jit_init failed\n");
        return 3;
    }
    MonoAssembly *assembly = mono_domain_assembly_open(domain, argv[1]);
    if (!assembly) {
        fprintf(stderr, "cannot open assembly %s\n", argv[1]);
        return 4;
    }
    char *rest[] = { argv[0], NULL };
    int rc = mono_jit_exec(domain, assembly, 1, rest);
    return rc;
}
