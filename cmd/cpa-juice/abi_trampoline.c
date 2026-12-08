#include "abi_trampoline.h"

extern int goPluginInit(void);
extern int goPluginCall(char* method, uint8_t* req, size_t len, cliproxy_buffer* out);
extern void goPluginFree(void* ptr, size_t len);
extern void goPluginShutdown(void);

static cliproxy_host_api host_api;
static int plugin_active = 0;

static int c_plugin_call(const char* method, const uint8_t* req, size_t len, cliproxy_buffer* out) {
	return goPluginCall((char*)method, (uint8_t*)req, len, out);
}

static void c_plugin_free(void* ptr, size_t len) {
	goPluginFree(ptr, len);
}

static void c_plugin_shutdown(void) {
	goPluginShutdown();
	host_api.host_ctx = NULL;
	host_api.call = NULL;
	host_api.free_buffer = NULL;
	__atomic_store_n(&plugin_active, 0, __ATOMIC_RELEASE);
}

int cliproxy_plugin_init(const cliproxy_host_api* host, cliproxy_plugin_api* plugin) {
	if (!host || !plugin || host->abi_version != 1 || !host->call || !host->free_buffer) {
		return 1;
	}
	int expected = 0;
	if (!__atomic_compare_exchange_n(&plugin_active, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
		// Reject overlapping initialization of the same resident binary image
		// until the previous instance's shutdown has finished draining.
		return 1;
	}
	host_api = *host;
	plugin->abi_version = 1;
	plugin->call = c_plugin_call;
	plugin->free_buffer = c_plugin_free;
	plugin->shutdown = c_plugin_shutdown;
	int rc = goPluginInit();
	if (rc != 0) {
		host_api.host_ctx = NULL;
		host_api.call = NULL;
		host_api.free_buffer = NULL;
		__atomic_store_n(&plugin_active, 0, __ATOMIC_RELEASE);
	}
	return rc;
}

int cpa_juice_host_call(const char* method, const uint8_t* req, size_t len, cliproxy_buffer* out) {
	if (!host_api.call) {
		return 1;
	}
	return host_api.call(host_api.host_ctx, method, req, len, out);
}

void cpa_juice_host_free(void* ptr, size_t len) {
	if (ptr && host_api.free_buffer) {
		host_api.free_buffer(ptr, len);
	}
}
