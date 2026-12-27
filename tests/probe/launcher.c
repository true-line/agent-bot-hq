#include <dlfcn.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
  glob_t found;
  if (glob("/opt/homebrew/opt/node/lib/libnode.*.dylib", 0, NULL, &found) == 0) {
    void *lib = dlopen(found.gl_pathv[0], RTLD_NOW | RTLD_GLOBAL);
    if (!lib) fprintf(stderr, "%s\n", dlerror());
    int (*start)(int, char **) = lib ? (int (*)(int, char **))dlsym(lib, "_ZN4node5StartEiPPc") : NULL;
    if (start) return start(argc, argv);
  }
  fprintf(stderr, "no libnode\n");
  return 1;
}
