/*
 * vzinject: spawn a target, inject an embedded Frida script, resume.
 * No Python, no gadget, no DYLD_INSERT_LIBRARIES.
 *
 *   vzinject /path/to/target [args...]
 *
 * Build needs the frida-core devkit (libfrida-core.a + frida-core.h):
 *   https://github.com/frida/frida/releases  ->
 *     frida-core-devkit-<ver>-macos-arm64e.tar.xz
 *
 * See accompanying Makefile.
 */

#include "frida-core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <mach-o/dyld.h>

/* trace_js.h defines: unsigned char trace_js[]; unsigned int trace_js_len; */
#include "trace_js.h"

static GMainLoop *loop = NULL;

static void on_message(FridaScript *script, const gchar *message,
                        GBytes *data, gpointer user_data)
{
	(void)script; (void)data; (void)user_data;

	JsonParser *parser = json_parser_new();
	if (json_parser_load_from_data(parser, message, -1, NULL)) {
		JsonObject *root =
			json_node_get_object(json_parser_get_root(parser));
		const gchar *type =
			json_object_get_string_member(root, "type");

		if (g_strcmp0(type, "log") == 0) {
			JsonNode *p =
				json_object_get_member(root, "payload");
			/* our script sends {kind:"log", line:"..."} */
			if (p && JSON_NODE_HOLDS_OBJECT(p)) {
				JsonObject *po = json_node_get_object(p);
				printf("[script] %s\n",
				   json_object_get_string_member(po, "line"));
			} else {
				printf("[log] %s\n",
				   json_object_get_string_member(root,
				                                 "payload"));
			}
		} else if (g_strcmp0(type, "error") == 0) {
			fprintf(stderr, "[error] %s\n",
			        json_object_get_string_member(root,
			                                      "description"));
		} else {
			printf("[msg] %s\n", message);
		}
	} else {
		printf("[raw] %s\n", message);
	}
	g_object_unref(parser);
}

static void on_signal(int sig)
{
	(void)sig;
	if (loop) g_main_loop_quit(loop);
}

/*
 * Resolve the absolute, symlink-free path of *this* binary. We use
 * _NSGetExecutablePath rather than argv[0] directly: argv[0] is whatever
 * the caller chose to pass in exec() (often just a basename when found
 * via PATH, sometimes a relative path, sometimes a lie), so resolving it
 * is unreliable for a drop-in shim. _NSGetExecutablePath always reports
 * the real image path; realpath() then collapses symlinks/.. so the
 * "_HOOKED" sibling is found next to the actual on-disk binary.
 */
static char *resolve_self(void)
{
	char raw[PATH_MAX];
	uint32_t size = sizeof(raw);
	if (_NSGetExecutablePath(raw, &size) != 0)
		return NULL; /* buffer too small: PATH_MAX should never hit */

	char *resolved = malloc(PATH_MAX);
	if (!resolved)
		return NULL;
	if (!realpath(raw, resolved)) {
		free(resolved);
		return NULL;
	}
	return resolved;
}

int main(int argc, char **argv)
{
	char *self = resolve_self();
	if (!self) {
		fprintf(stderr, "could not resolve own path\n");
		return 1;
	}

	/* target = <self>_HOOKED */
	size_t tlen = strlen(self) + strlen("_HOOKED") + 1;
	char *target = malloc(tlen);
	if (!target) {
		fprintf(stderr, "oom\n");
		return 1;
	}
	snprintf(target, tlen, "%s_HOOKED", self);
	free(self);

	if (access(target, X_OK) != 0) {
		fprintf(stderr, "target not executable: %s\n", target);
		free(target);
		return 1;
	}

	frida_init();

	GError *error = NULL;
	FridaDeviceManager *mgr = frida_device_manager_new();

	FridaDeviceList *devices =
		frida_device_manager_enumerate_devices_sync(mgr, NULL, &error);
	if (error) {
		fprintf(stderr, "enumerate: %s\n", error->message);
		return 1;
	}

	FridaDevice *local = NULL;
	gint n = frida_device_list_size(devices);
	for (gint i = 0; i < n; i++) {
		FridaDevice *d = frida_device_list_get(devices, i);
		if (frida_device_get_dtype(d) == FRIDA_DEVICE_TYPE_LOCAL) {
			local = g_object_ref(d);
			break;
		}
		g_object_unref(d);
	}
	frida_unref(devices);
	if (!local) {
		fprintf(stderr, "no local device\n");
		return 1;
	}

	/*
	 * Forward the original invocation verbatim, only swapping the
	 * image: spawn argv = [ target, argv[1], argv[2], ... ]. The
	 * child sees argc unchanged and the same parameters the original
	 * would have received, so this stays a transparent drop-in.
	 */
	const gchar **spawn_argv = g_new(const gchar *, argc);
	spawn_argv[0] = target;
	for (int i = 1; i < argc; i++)
		spawn_argv[i] = argv[i];

	FridaSpawnOptions *opts = frida_spawn_options_new();
	frida_spawn_options_set_argv(opts,
	                             (const gchar * const *)spawn_argv,
	                             argc);
  //frida_spawn_options_set_stdio(opts, FRIDA_STDIO_INHERIT);

	guint pid = frida_device_spawn_sync(local, target, opts,
	                                     NULL, &error);
	g_free(spawn_argv);
	g_object_unref(opts);
	if (error) {
		fprintf(stderr, "spawn: %s\n", error->message);
		return 1;
	}
	fprintf(stderr, "[+] spawned pid=%u (suspended)\n", pid);

	FridaSession *session =
		frida_device_attach_sync(local, pid, NULL, NULL, &error);
	if (error) {
		fprintf(stderr, "attach: %s\n", error->message);
		return 1;
	}

	gchar *src = g_strndup((const gchar *)trace_js, trace_js_len);

	FridaScriptOptions *sopts = frida_script_options_new();
	frida_script_options_set_name(sopts, "embedded");
	frida_script_options_set_runtime(sopts, FRIDA_SCRIPT_RUNTIME_QJS);

	FridaScript *script =
		frida_session_create_script_sync(session, src, sopts,
		                                 NULL, &error);
	g_free(src);
	g_object_unref(sopts);
	if (error) {
		fprintf(stderr, "create_script: %s\n", error->message);
		return 1;
	}

	g_signal_connect(script, "message", G_CALLBACK(on_message), NULL);

	frida_script_load_sync(script, NULL, &error);
	if (error) {
		fprintf(stderr, "load: %s\n", error->message);
		return 1;
	}
	fprintf(stderr, "[+] script loaded; resuming\n");

	frida_device_resume_sync(local, pid, NULL, &error);
	if (error) {
		fprintf(stderr, "resume: %s\n", error->message);
		return 1;
	}

	signal(SIGINT,  on_signal);
	signal(SIGTERM, on_signal);

	loop = g_main_loop_new(NULL, FALSE);
	g_main_loop_run(loop);

	fprintf(stderr, "[+] tearing down\n");
	frida_script_unload_sync(script, NULL, NULL);
	g_object_unref(script);
	frida_session_detach_sync(session, NULL, NULL);
	g_object_unref(session);
	g_object_unref(local);
	frida_unref(mgr);
	g_main_loop_unref(loop);
	frida_deinit();
	return 0;
}
