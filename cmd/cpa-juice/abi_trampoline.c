#include "abi_trampoline.h"
#include <pthread.h>

extern int goPluginInit(void);
extern int goPluginCall(char* method, uint8_t* req, size_t len, cliproxy_buffer* out);
extern void goPluginFree(void* ptr, size_t len);
extern void goPluginShutdown(void);

#define MAX_PLUGIN_SLOTS 16

static pthread_mutex_t host_api_mu = PTHREAD_MUTEX_INITIALIZER;
static cliproxy_host_api host_api;
static cliproxy_host_api slot_host_api[MAX_PLUGIN_SLOTS];
static int slot_active[MAX_PLUGIN_SLOTS];
static int slot_quiesced[MAX_PLUGIN_SLOTS];
static int slot_prev_owner[MAX_PLUGIN_SLOTS];
static int owner_slot = -1;
static int draining = 0;
static int recycle_cursor = 0;

static int c_plugin_call_slot(int slot, const char* method, const uint8_t* req, size_t len, cliproxy_buffer* out) {
	pthread_mutex_lock(&host_api_mu);
	if (slot >= 0 && slot < MAX_PLUGIN_SLOTS && slot_active[slot] && owner_slot != slot) {
		// Restored client (e.g. after canceled hot reload) reclaims host_api ownership.
		owner_slot = slot;
		host_api = slot_host_api[slot];
		slot_quiesced[slot] = 0;
	}
	pthread_mutex_unlock(&host_api_mu);
	return goPluginCall((char*)method, (uint8_t*)req, len, out);
}

static void c_plugin_free(void* ptr, size_t len) {
	goPluginFree(ptr, len);
}

void cpa_juice_mark_quiesced(void) {
	pthread_mutex_lock(&host_api_mu);
	if (owner_slot >= 0 && owner_slot < MAX_PLUGIN_SLOTS && slot_active[owner_slot]) {
		slot_quiesced[owner_slot] = 1;
	}
	pthread_mutex_unlock(&host_api_mu);
}

static void c_plugin_shutdown_slot(int slot) {
	pthread_mutex_lock(&host_api_mu);
	if (slot < 0 || slot >= MAX_PLUGIN_SLOTS || !slot_active[slot]) {
		pthread_mutex_unlock(&host_api_mu);
		return;
	}
	if (slot != owner_slot) {
		// Retired client shutting down after a newer client took ownership:
		// release its slot without stopping the active owner.
		slot_active[slot] = 0;
		slot_quiesced[slot] = 0;
		slot_prev_owner[slot] = -1;
		pthread_mutex_unlock(&host_api_mu);
		return;
	}
	// Keep draining=1 (and do NOT mark slot_quiesced=1) while goPluginShutdown
	// drains so no overlapping init can race app.stop()'s WaitGroup.
	draining = 1;
	pthread_mutex_unlock(&host_api_mu);

	goPluginShutdown();

	pthread_mutex_lock(&host_api_mu);
	draining = 0;
	int prev = slot_prev_owner[slot];
	slot_active[slot] = 0;
	slot_quiesced[slot] = 0;
	slot_prev_owner[slot] = -1;
	if (owner_slot == slot) {
		if (prev >= 0 && prev < MAX_PLUGIN_SLOTS && slot_active[prev]) {
			// Restore previous quiesced owner's callback table for hot-reload rollback.
			owner_slot = prev;
			host_api = slot_host_api[prev];
		} else {
			host_api.host_ctx = NULL;
			host_api.call = NULL;
			host_api.free_buffer = NULL;
			owner_slot = -1;
		}
	}
	pthread_mutex_unlock(&host_api_mu);
}

#define DEFINE_SLOT_FNS(N) \
	static int c_plugin_call_##N(const char* method, const uint8_t* req, size_t len, cliproxy_buffer* out) { \
		return c_plugin_call_slot(N, method, req, len, out); \
	} \
	static void c_plugin_shutdown_##N(void) { c_plugin_shutdown_slot(N); }

DEFINE_SLOT_FNS(0)
DEFINE_SLOT_FNS(1)
DEFINE_SLOT_FNS(2)
DEFINE_SLOT_FNS(3)
DEFINE_SLOT_FNS(4)
DEFINE_SLOT_FNS(5)
DEFINE_SLOT_FNS(6)
DEFINE_SLOT_FNS(7)
DEFINE_SLOT_FNS(8)
DEFINE_SLOT_FNS(9)
DEFINE_SLOT_FNS(10)
DEFINE_SLOT_FNS(11)
DEFINE_SLOT_FNS(12)
DEFINE_SLOT_FNS(13)
DEFINE_SLOT_FNS(14)
DEFINE_SLOT_FNS(15)

static const cliproxy_plugin_call_fn call_table[MAX_PLUGIN_SLOTS] = {
	c_plugin_call_0,  c_plugin_call_1,  c_plugin_call_2,  c_plugin_call_3,
	c_plugin_call_4,  c_plugin_call_5,  c_plugin_call_6,  c_plugin_call_7,
	c_plugin_call_8,  c_plugin_call_9,  c_plugin_call_10, c_plugin_call_11,
	c_plugin_call_12, c_plugin_call_13, c_plugin_call_14, c_plugin_call_15,
};

static const cliproxy_plugin_shutdown_fn shutdown_table[MAX_PLUGIN_SLOTS] = {
	c_plugin_shutdown_0,  c_plugin_shutdown_1,  c_plugin_shutdown_2,  c_plugin_shutdown_3,
	c_plugin_shutdown_4,  c_plugin_shutdown_5,  c_plugin_shutdown_6,  c_plugin_shutdown_7,
	c_plugin_shutdown_8,  c_plugin_shutdown_9,  c_plugin_shutdown_10, c_plugin_shutdown_11,
	c_plugin_shutdown_12, c_plugin_shutdown_13, c_plugin_shutdown_14, c_plugin_shutdown_15,
};

int cliproxy_plugin_init(const cliproxy_host_api* host, cliproxy_plugin_api* plugin) {
	if (!host || !plugin || host->abi_version != 1 || !host->call || !host->free_buffer) {
		return 1;
	}
	pthread_mutex_lock(&host_api_mu);
	if (draining) {
		pthread_mutex_unlock(&host_api_mu);
		return 1;
	}
	int free_slot = -1;
	for (int i = 0; i < MAX_PLUGIN_SLOTS; i++) {
		if (slot_active[i] && !slot_quiesced[i]) {
			pthread_mutex_unlock(&host_api_mu);
			// Reject overlapping initialization while an unquiesced owner is active.
			return 1;
		}
		if (!slot_active[i] && free_slot < 0) {
			free_slot = i;
		}
	}
	if (free_slot < 0) {
		// All slots are retired quiesced clients; recycle a non-owner slot so
		// repeated hot-reloads of identical binaries never exhaust capacity.
		for (int n = 0; n < MAX_PLUGIN_SLOTS; n++) {
			int idx = (recycle_cursor + n) % MAX_PLUGIN_SLOTS;
			if (idx != owner_slot && slot_quiesced[idx]) {
				free_slot = idx;
				recycle_cursor = (idx + 1) % MAX_PLUGIN_SLOTS;
				break;
			}
		}
	}
	if (free_slot < 0) {
		pthread_mutex_unlock(&host_api_mu);
		return 1;
	}
	int prev_owner = owner_slot;
	slot_active[free_slot] = 1;
	slot_quiesced[free_slot] = 0;
	slot_prev_owner[free_slot] = prev_owner;
	slot_host_api[free_slot] = *host;
	owner_slot = free_slot;
	host_api = *host;
	pthread_mutex_unlock(&host_api_mu);

	plugin->abi_version = 1;
	plugin->call = call_table[free_slot];
	plugin->free_buffer = c_plugin_free;
	plugin->shutdown = shutdown_table[free_slot];
	int rc = goPluginInit();
	if (rc != 0) {
		pthread_mutex_lock(&host_api_mu);
		slot_active[free_slot] = 0;
		slot_quiesced[free_slot] = 0;
		slot_prev_owner[free_slot] = -1;
		if (owner_slot == free_slot) {
			if (prev_owner >= 0 && prev_owner < MAX_PLUGIN_SLOTS && slot_active[prev_owner]) {
				owner_slot = prev_owner;
				host_api = slot_host_api[prev_owner];
			} else {
				host_api.host_ctx = NULL;
				host_api.call = NULL;
				host_api.free_buffer = NULL;
				owner_slot = -1;
			}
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
