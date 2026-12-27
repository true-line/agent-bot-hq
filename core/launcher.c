// Runs HQ's code in a program with HQ's own name. macOS names a background
// item and a process after its executable file, so a service started as "node"
// shows as "node", also when a script or a link with another name starts it.
// Homebrew builds node as a library, so this program loads that and becomes
// node itself. core/service.mjs installs one copy per service, named after it.
//
// AGENT_BOT_HQ_NODE is the node to use. The arguments are node's.
#include <dlfcn.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef int (*node_start)(int, char **);

// node::Start(int, char**) of the libnode that belongs to this node.
static node_start find_start(const char *node) {
  char dir[1024], pattern[1100];
  if (strlcpy(dir, node, sizeof dir) >= sizeof dir) return NULL;
  char *slash = strrchr(dir, '/');
  if (slash == NULL) return NULL;
  *slash = '\0';
  snprintf(pattern, sizeof pattern, "%s/../lib/libnode.*.dylib", dir);
  glob_t found;
  if (glob(pattern, 0, NULL, &found) != 0) {
    fprintf(stderr, "agent-bot-hq: %s has no libnode\n", node);
    return NULL;
  }
  node_start start = NULL;
  for (size_t i = 0; i < found.gl_pathc && start == NULL; i++) {
    void *lib = dlopen(found.gl_pathv[i], RTLD_NOW | RTLD_GLOBAL);
    if (lib != NULL) start = (node_start)dlsym(lib, "_ZN4node5StartEiPPc");
    if (start == NULL) fprintf(stderr, "agent-bot-hq: %s\n", dlerror());
  }
  globfree(&found);
  return start;
}

int main(int argc, char **argv) {
  const char *node = getenv("AGENT_BOT_HQ_NODE");
  if (node == NULL || node[0] != '/') {
    fprintf(stderr, "agent-bot-hq: AGENT_BOT_HQ_NODE must be the path of node\n");
    return 78;
  }
  node_start start = find_start(node);
  if (start != NULL) return start(argc, argv);
  // Running under node's name is better than not running.
  fprintf(stderr, "agent-bot-hq: running as node\n");
  argv[0] = (char *)node;
  execv(node, argv);
  perror(node);
  return 127;
}
