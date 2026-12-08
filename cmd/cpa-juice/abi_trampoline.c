#include "abi_trampoline.h"
#include <pthread.h>

extern int goPluginInit(void);
extern int goPluginCall(char* method, uint8_t* req, size_t len, cliproxy_buffer* out);
extern void goPluginFree(void* ptr, size_t len);
extern void goPluginShutdown(void);

static pthread_mutex_t host_api_mu = PTHREAD_MUTEX_INITIALIZER;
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
	pthread_mutex_lock(&host_api_mu);
	host_api.host_ctx = NULL;
	host_api.call = NULL;
	host_api.free_buffer = NULL;
	plugin_active = 0;
	pthread_mutex_unlock(&host_api_mu);
}

int cliproxy_plugin_init(const cliproxy_host_api* host, cliproxy_plugin_api* plugin) {
	if (!host || !plugin || host->abi_version != 1 || !host->call || !host->free_buffer) {
		return 1;
	}
	pthread_mutex_lock(&host_api_mu);
	if (plugin_active) {
		pthread_mutex_unlock(&host_api_mu);
		// Reject overlapping initialization of the same resident binary image
		// until the previous instance's shutdown has finished draining.
		return 1;
	}
	plugin_active = 1;
	host_api = *host;
	pthread_mutex_unlock(&host_api_mu);

	plugin->abi_version = 1;
	plugin->call = c_plugin_call;
	plugin->free_buffer = c_plugin_free;
	plugin->shutdown = c_plugin_shutdown;
	int rc = goPluginInit();
	if (rc != 0) {
		pthread_mutex_lock(&host_api_mu);
		host_api.host_ctx = NULL;
		host_api.call = NULL;
		host_api.free_buffer = NULL;
		plugin_active = 0;
		pthread_mutex_unlock(&host_api_mu);
	}
	return rc;
}

int cpa_juice_host_call(const char* method, const uint8_t* req, size_t len, cliproxy_buffer* out) {
	pthread_mutex_lock(&host_api_mu);
	cliproxy_host_api snap = host_api;
	pthread_mutex_unlock(&host_api_mu);
	if (!snap.call) {
		return 1;
	}
	return snap.call(snap.host_ctx, method, req, len, out);
}

void cpa_juice_host_free(void* ptr, size_t len) {
	if (!ptr) {
		return;
	}
	pthread_mutex_lock(&host_api_mu);
	cliproxy_host_api snap = host_api;
	pthread_mutex_unlock(&host_api_mu);
	if (snap.free_buffer) {
		snap.free_buffer(ptr, len);
	}
}
