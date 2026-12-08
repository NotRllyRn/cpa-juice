#include "abi_trampoline.h"
#include <pthread.h>

extern int goPluginInit(void);
extern int goPluginCall(char* method, uint8_t* req, size_t len, cliproxy_buffer* out);
extern void goPluginFree(void* ptr, size_t len);
extern void goPluginShutdown(void);

static pthread_mutex_t host_api_mu = PTHREAD_MUTEX_INITIALIZER;
static cliproxy_host_api host_api;
static int active_clients = 0;
static int plugin_quiesced = 0;

static int c_plugin_call(const char* method, const uint8_t* req, size_t len, cliproxy_buffer* out) {
	return goPluginCall((char*)method, (uint8_t*)req, len, out);
}

static void c_plugin_free(void* ptr, size_t len) {
	goPluginFree(ptr, len);
}

void cpa_juice_mark_quiesced(void) {
	pthread_mutex_lock(&host_api_mu);
	plugin_quiesced = 1;
	pthread_mutex_unlock(&host_api_mu);
}

static void c_plugin_shutdown(void) {
	pthread_mutex_lock(&host_api_mu);
	if (active_clients > 1) {
		// Another newer client has already been initialized on this resident
		// image after quiesce; decrement refcount without stopping the active app.
		active_clients--;
		pthread_mutex_unlock(&host_api_mu);
		return;
	}
	pthread_mutex_unlock(&host_api_mu);

	goPluginShutdown();

	pthread_mutex_lock(&host_api_mu);
	if (active_clients > 0) {
		active_clients--;
	}
	if (active_clients == 0) {
		host_api.host_ctx = NULL;
		host_api.call = NULL;
		host_api.free_buffer = NULL;
		plugin_quiesced = 0;
	}
	pthread_mutex_unlock(&host_api_mu);
}

int cliproxy_plugin_init(const cliproxy_host_api* host, cliproxy_plugin_api* plugin) {
	if (!host || !plugin || host->abi_version != 1 || !host->call || !host->free_buffer) {
		return 1;
	}
	pthread_mutex_lock(&host_api_mu);
	if (active_clients > 0 && !plugin_quiesced) {
		pthread_mutex_unlock(&host_api_mu);
		// Reject overlapping initialization of an unquiesced active instance.
		return 1;
	}
	active_clients++;
	plugin_quiesced = 0;
	host_api = *host;
	pthread_mutex_unlock(&host_api_mu);

	plugin->abi_version = 1;
	plugin->call = c_plugin_call;
	plugin->free_buffer = c_plugin_free;
	plugin->shutdown = c_plugin_shutdown;
	int rc = goPluginInit();
	if (rc != 0) {
		pthread_mutex_lock(&host_api_mu);
		if (active_clients > 0) {
			active_clients--;
		}
		if (active_clients == 0) {
			host_api.host_ctx = NULL;
			host_api.call = NULL;
			host_api.free_buffer = NULL;
			plugin_quiesced = 0;
		}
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
