#include "abi_trampoline.h"
#include <pthread.h>
#include <string.h>

extern int goPluginInit(void);
extern int goPluginCall(int is_owner, char* method, uint8_t* req, size_t len, cliproxy_buffer* out);
extern void goPluginFree(void* ptr, size_t len);
extern void goPluginShutdown(void);

// Static trampoline slots give every loaded client its own call and shutdown
// function pointers. Active slots are never recycled until their shutdown
// finishes, preventing ABA between delayed retired shutdowns and new loads.
#define MAX_PLUGIN_SLOTS 256

static pthread_mutex_t host_api_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t host_api_cond = PTHREAD_COND_INITIALIZER;
static cliproxy_host_api host_api;
static cliproxy_host_api slot_host_api[MAX_PLUGIN_SLOTS];
static int slot_active[MAX_PLUGIN_SLOTS];
static int slot_quiesced[MAX_PLUGIN_SLOTS];
static int slot_inflight[MAX_PLUGIN_SLOTS];
static int slot_prev_owner[MAX_PLUGIN_SLOTS];
static int owner_slot = -1;
static int draining = 0;

static int c_plugin_call_slot(int slot, const char* method, const uint8_t* req, size_t len, cliproxy_buffer* out) {
	int is_quiesce = (method != NULL && strcmp(method, "plugin.quiesce") == 0);
	int is_resume = (method != NULL && (strcmp(method, "plugin.register") == 0 || strcmp(method, "plugin.reconfigure") == 0));
	int is_shutdown = (method != NULL && strcmp(method, "plugin.shutdown") == 0);
	int counted = 0;

	pthread_mutex_lock(&host_api_mu);
	int is_owner = (slot >= 0 && slot < MAX_PLUGIN_SLOTS && slot == owner_slot && slot_active[slot]);
	if (is_owner) {
		if (is_resume && slot_quiesced[slot]) {
			// Active owner resumed (e.g. after hot-reload rollback).
			slot_quiesced[slot] = 0;
		} else if (is_quiesce) {
			// Block new non-lifecycle RPCs on this slot immediately while quiescing.
			slot_quiesced[slot] = 1;
		} else if (slot_quiesced[slot] && !is_shutdown) {
			// Quiesced slot must not admit new non-lifecycle RPCs.
			is_owner = 0;
		}
		if (is_owner && !is_quiesce) {
			slot_inflight[slot]++;
			counted = 1;
		}
	}
	pthread_mutex_unlock(&host_api_mu);

	int rc = goPluginCall(is_owner, (char*)method, (uint8_t*)req, len, out);

	pthread_mutex_lock(&host_api_mu);
	if (counted) {
		slot_inflight[slot]--;
		if (slot_inflight[slot] == 0) {
			pthread_cond_broadcast(&host_api_cond);
		}
	}
	if (is_quiesce && slot >= 0 && slot < MAX_PLUGIN_SLOTS && slot_active[slot]) {
		slot_quiesced[slot] = 1;
		// Drain any RPC admitted on this slot before quiesce began so no paused
		// retired RPC can cross into a replacement client's lifecycle.
		while (slot_inflight[slot] > 0) {
			pthread_cond_wait(&host_api_cond, &host_api_mu);
		}
	}
	pthread_mutex_unlock(&host_api_mu);
	return rc;
}

static void c_plugin_free(void* ptr, size_t len) {
	goPluginFree(ptr, len);
}

static void c_plugin_shutdown_slot(int slot) {
	pthread_mutex_lock(&host_api_mu);
	if (slot < 0 || slot >= MAX_PLUGIN_SLOTS || !slot_active[slot]) {
		pthread_mutex_unlock(&host_api_mu);
		return;
	}
	if (slot != owner_slot) {
		// Retired client shutting down after a newer client took ownership:
		// unlink it from any rollback chain and release its slot without
		// stopping the active owner.
		int prev = slot_prev_owner[slot];
		for (int i = 0; i < MAX_PLUGIN_SLOTS; i++) {
			if (slot_active[i] && slot_prev_owner[i] == slot) {
				slot_prev_owner[i] = prev;
			}
		}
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

#define DEFINE_SLOT_PAIR(ID) \
	static int c_plugin_call_##ID(const char* method, const uint8_t* req, size_t len, cliproxy_buffer* out) { \
		return c_plugin_call_slot(ID, method, req, len, out); \
	} \
	static void c_plugin_shutdown_##ID(void) { c_plugin_shutdown_slot(ID); }

#define FOR_EACH_SLOT(M) \
	M(0)   M(1)   M(2)   M(3)   M(4)   M(5)   M(6)   M(7)   M(8)   M(9)   M(10)  M(11)  M(12)  M(13)  M(14)  M(15)  \
	M(16)  M(17)  M(18)  M(19)  M(20)  M(21)  M(22)  M(23)  M(24)  M(25)  M(26)  M(27)  M(28)  M(29)  M(30)  M(31)  \
	M(32)  M(33)  M(34)  M(35)  M(36)  M(37)  M(38)  M(39)  M(40)  M(41)  M(42)  M(43)  M(44)  M(45)  M(46)  M(47)  \
	M(48)  M(49)  M(50)  M(51)  M(52)  M(53)  M(54)  M(55)  M(56)  M(57)  M(58)  M(59)  M(60)  M(61)  M(62)  M(63)  \
	M(64)  M(65)  M(66)  M(67)  M(68)  M(69)  M(70)  M(71)  M(72)  M(73)  M(74)  M(75)  M(76)  M(77)  M(78)  M(79)  \
	M(80)  M(81)  M(82)  M(83)  M(84)  M(85)  M(86)  M(87)  M(88)  M(89)  M(90)  M(91)  M(92)  M(93)  M(94)  M(95)  \
	M(96)  M(97)  M(98)  M(99)  M(100) M(101) M(102) M(103) M(104) M(105) M(106) M(107) M(108) M(109) M(110) M(111) \
	M(112) M(113) M(114) M(115) M(116) M(117) M(118) M(119) M(120) M(121) M(122) M(123) M(124) M(125) M(126) M(127) \
	M(128) M(129) M(130) M(131) M(132) M(133) M(134) M(135) M(136) M(137) M(138) M(139) M(140) M(141) M(142) M(143) \
	M(144) M(145) M(146) M(147) M(148) M(149) M(150) M(151) M(152) M(153) M(154) M(155) M(156) M(157) M(158) M(159) \
	M(160) M(161) M(162) M(163) M(164) M(165) M(166) M(167) M(168) M(169) M(170) M(171) M(172) M(173) M(174) M(175) \
	M(176) M(177) M(178) M(179) M(180) M(181) M(182) M(183) M(184) M(185) M(186) M(187) M(188) M(189) M(190) M(191) \
	M(192) M(193) M(194) M(195) M(196) M(197) M(198) M(199) M(200) M(201) M(202) M(203) M(204) M(205) M(206) M(207) \
	M(208) M(209) M(210) M(211) M(212) M(213) M(214) M(215) M(216) M(217) M(218) M(219) M(220) M(221) M(222) M(223) \
	M(224) M(225) M(226) M(227) M(228) M(229) M(230) M(231) M(232) M(233) M(234) M(235) M(236) M(237) M(238) M(239) \
	M(240) M(241) M(242) M(243) M(244) M(245) M(246) M(247) M(248) M(249) M(250) M(251) M(252) M(253) M(254) M(255)

FOR_EACH_SLOT(DEFINE_SLOT_PAIR)

#define CALL_ENTRY(ID) c_plugin_call_##ID,
#define SHUTDOWN_ENTRY(ID) c_plugin_shutdown_##ID,

static const cliproxy_plugin_call_fn call_table[MAX_PLUGIN_SLOTS] = {
	FOR_EACH_SLOT(CALL_ENTRY)
};

static const cliproxy_plugin_shutdown_fn shutdown_table[MAX_PLUGIN_SLOTS] = {
	FOR_EACH_SLOT(SHUTDOWN_ENTRY)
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
		if (slot_active[i] && (!slot_quiesced[i] || slot_inflight[i] > 0)) {
			pthread_mutex_unlock(&host_api_mu);
			// Reject overlapping initialization while an unquiesced or in-flight owner is active.
			return 1;
		}
		if (!slot_active[i] && free_slot < 0) {
			free_slot = i;
		}
	}
	if (free_slot < 0) {
		// Fail closed if all slots still have un-shut-down clients; never recycle
		// an active slot whose delayed shutdown could later stop a live owner.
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
