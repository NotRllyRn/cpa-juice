#ifndef CPA_JUICE_ABI_TRAMPOLINE_H
#define CPA_JUICE_ABI_TRAMPOLINE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

int cliproxy_plugin_init(const cliproxy_host_api* host, cliproxy_plugin_api* plugin);
int cpa_juice_host_call(const char* method, const uint8_t* req, size_t len, cliproxy_buffer* out);
void cpa_juice_host_free(void* ptr, size_t len);
void cpa_juice_mark_quiesced(void);

#endif
