/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

/* Ported from mgba-3ds-ap (src/feature/bhc-server.c) to gpSP's memory. */
#include <stdio.h>
#include "bhc_server.h"

#ifdef HAVE_BHC
#include <3ds.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <json-c/json.h>
#include "net.h"

#define BHC_PORT_FIRST 43055
#define BHC_PORT_COUNT 5
#define BHC_SCRIPT_VERSION "1"
#define BHC_POLL_MS 100
#define BHC_WAIT_SLICE_NS (50 * 1000000LL)
#define BHC_TIMEOUT_MS 5000
#define BHC_RECV_CHUNK 4096

extern u8  ewram[], iwram[], vram[], bios_rom[], gamepak_backup[];
extern u16 oam_ram[], palette_ram[];
extern u8 *gamepak_buffers[];
extern u32 gamepak_size, gamepak_buffer_count, gamepak_file_blocks;
extern const unsigned gamepak_buffer_blocksize;
u32  read_memory8(u32 address);
u32  read_memory16(u32 address);
u8   write_memory8(u32 address, u8 value);
u8   write_memory16(u32 address, u16 value);
bool gamepak_must_swap(void);
u32  gpsp_backup_size(void);
void flush_translation_cache_ram_after_interp(void);

enum bhc_type
{
   BHC_UNKNOWN,
   BHC_PING,
   BHC_SYSTEM,
   BHC_PREFERRED_CORES,
   BHC_HASH,
   BHC_MEMORY_SIZE,
   BHC_GUARD,
   BHC_LOCK,
   BHC_UNLOCK,
   BHC_READ,
   BHC_WRITE,
   BHC_DISPLAY_MESSAGE,
   BHC_SET_MESSAGE_INTERVAL,
};

static const struct
{
   const char *request;
   const char *response;
} bhc_types[] = {
   [BHC_UNKNOWN] = { NULL, "ERROR" },
   [BHC_PING] = { "PING", "PONG" },
   [BHC_SYSTEM] = { "SYSTEM", "SYSTEM_RESPONSE" },
   [BHC_PREFERRED_CORES] = { "PREFERRED_CORES", "PREFERRED_CORES_RESPONSE" },
   [BHC_HASH] = { "HASH", "HASH_RESPONSE" },
   [BHC_MEMORY_SIZE] = { "MEMORY_SIZE", "MEMORY_SIZE_RESPONSE" },
   [BHC_GUARD] = { "GUARD", "GUARD_RESPONSE" },
   [BHC_LOCK] = { "LOCK", "LOCKED" },
   [BHC_UNLOCK] = { "UNLOCK", "UNLOCKED" },
   [BHC_READ] = { "READ", "READ_RESPONSE" },
   [BHC_WRITE] = { "WRITE", "WRITE_RESPONSE" },
   [BHC_DISPLAY_MESSAGE] = { "DISPLAY_MESSAGE", "DISPLAY_MESSAGE_RESPONSE" },
   [BHC_SET_MESSAGE_INTERVAL] = { "SET_MESSAGE_INTERVAL", "SET_MESSAGE_INTERVAL_RESPONSE" },
};

enum { D_NONE = -1, D_BUS, D_BIOS, D_ROM, D_EWRAM, D_IWRAM, D_WRAM, D_VRAM, D_PALRAM, D_OAM, D_SRAM };

static const struct
{
   const char *name;
   int id;
} bhc_domains[] = {
   { "System Bus", D_BUS },
   { "BIOS", D_BIOS },
   { "ROM", D_ROM },
   { "EWRAM", D_EWRAM },
   { "IWRAM", D_IWRAM },
   { "Combined WRAM", D_WRAM },
   { "VRAM", D_VRAM },
   { "PALRAM", D_PALRAM },
   { "OAM", D_OAM },
   { "SRAM", D_SRAM },
   { "CartRAM", D_SRAM },
};

struct bhc_request
{
   enum bhc_type type;
   char domain_name[32];
   int domain;
   u32 address;
   u32 size;
   u8 *data;
   size_t data_size;
   char *text;

   bool skipped;
   const char *error;
   char error_buffer[64];
   bool guard_passed;
   u8 *result;
   u64 value;
};

enum { BHC_OFF, BHC_NET_FAILED, BHC_RUNNING };

static struct
{
   int state;
   Thread thread;
   LightLock lock;
   CondVar batch_ready;
   CondVar batch_done;

   volatile bool stop;
   volatile bool connected;
   volatile bool hashed;
   bool locked;
   bool batch_pending;
   bool ram_written;
   struct bhc_request *batch;
   size_t batch_size;

   int listener;
   int client;
   volatile u32 addr;
   volatile int port;
   u32 crc;
   char message[96];

   char *in;
   size_t in_length;
   size_t in_capacity;
   char *out;
   size_t out_length;
   size_t out_capacity;
} bhc;

static const char b64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int b64_value(char c)
{
   if (c >= 'A' && c <= 'Z')
      return c - 'A';
   if (c >= 'a' && c <= 'z')
      return c - 'a' + 26;
   if (c >= '0' && c <= '9')
      return c - '0' + 52;
   if (c == '+')
      return 62;
   if (c == '/')
      return 63;
   return -1;
}

static u8 *b64_decode(const char *in, size_t *out_size)
{
   size_t length = strlen(in), o = 0, i;
   u8 *out = (u8*)malloc(length / 4 * 3 + 3);
   u32 bits = 0;
   int nbits = 0;
   for (i = 0; i < length; i++)
   {
      int value;
      if (in[i] == '=')
         break;
      value = b64_value(in[i]);
      if (value < 0)
      {
         free(out);
         return NULL;
      }
      bits = (bits << 6) | value;
      nbits += 6;
      if (nbits >= 8)
      {
         nbits -= 8;
         out[o++] = bits >> nbits;
         bits &= (1 << nbits) - 1;
      }
   }
   *out_size = o;
   return out;
}

static void out_reserve(size_t extra)
{
   size_t capacity;
   if (bhc.out_length + extra <= bhc.out_capacity)
      return;
   capacity = bhc.out_capacity ? bhc.out_capacity : 1024;
   while (capacity < bhc.out_length + extra)
      capacity *= 2;
   bhc.out = (char*)realloc(bhc.out, capacity);
   bhc.out_capacity = capacity;
}

static void out_append(const char *text)
{
   size_t length = strlen(text);
   out_reserve(length);
   memcpy(&bhc.out[bhc.out_length], text, length);
   bhc.out_length += length;
}

static void out_printf(const char *format, ...)
{
   char buffer[128];
   va_list args;
   va_start(args, format);
   vsnprintf(buffer, sizeof(buffer), format, args);
   va_end(args);
   out_append(buffer);
}

static void out_string(const char *text)
{
   out_reserve(strlen(text) * 6 + 2);
   bhc.out[bhc.out_length++] = '"';
   for (; *text; text++)
   {
      unsigned char c = *text;
      if (c == '"' || c == '\\')
      {
         bhc.out[bhc.out_length++] = '\\';
         bhc.out[bhc.out_length++] = c;
      }
      else if (c < 0x20)
         bhc.out_length += sprintf(&bhc.out[bhc.out_length], "\\u%04x", c);
      else
         bhc.out[bhc.out_length++] = c;
   }
   bhc.out[bhc.out_length++] = '"';
}

static void out_base64(const u8 *data, size_t size)
{
   char *out;
   size_t i;
   out_reserve((size + 2) / 3 * 4 + 2);
   out = &bhc.out[bhc.out_length];
   *out++ = '"';
   for (i = 0; i + 2 < size; i += 3)
   {
      u32 bits = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
      *out++ = b64_chars[(bits >> 18) & 0x3F];
      *out++ = b64_chars[(bits >> 12) & 0x3F];
      *out++ = b64_chars[(bits >> 6) & 0x3F];
      *out++ = b64_chars[bits & 0x3F];
   }
   if (i < size)
   {
      u32 bits = data[i] << 16;
      if (i + 1 < size)
         bits |= data[i + 1] << 8;
      *out++ = b64_chars[(bits >> 18) & 0x3F];
      *out++ = b64_chars[(bits >> 12) & 0x3F];
      *out++ = i + 1 < size ? b64_chars[(bits >> 6) & 0x3F] : '=';
      *out++ = '=';
   }
   *out++ = '"';
   bhc.out_length = out - bhc.out;
}

static u32 crc32_update(u32 crc, const u8 *data, size_t size)
{
   static u32 table[256];
   size_t i;
   if (!table[1])
   {
      u32 n, k;
      for (n = 0; n < 256; n++)
      {
         u32 c = n;
         for (k = 0; k < 8; k++)
            c = c & 1 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
         table[n] = c;
      }
   }
   for (i = 0; i < size; i++)
      crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
   return crc;
}

/* Run on the main thread: with a swapped ROM, reads can load pages */
static void hash_header(void)
{
   u8 header[0xC0];
   u32 i;
   for (i = 0; i < sizeof(header); i++)
      header[i] = read_memory8(0x08000000 + i);
   bhc.crc = ~crc32_update(0xFFFFFFFF, header, sizeof(header));
}

/* 0xC4-0xC9 are the cartridge GPIO registers, which gpSP writes into the ROM */
static void hash_rom(void)
{
   u32 crc = 0xFFFFFFFF;
   u32 left = gamepak_file_blocks << 15, i;
   if (left > gamepak_buffer_count * gamepak_buffer_blocksize)
      left = gamepak_buffer_count * gamepak_buffer_blocksize;
   for (i = 0; left && !bhc.stop; i++)
   {
      const u8 *block = gamepak_buffers[i];
      u32 n = left < gamepak_buffer_blocksize ? left : gamepak_buffer_blocksize;
      if (i == 0 && n > 0xCA)
      {
         crc = crc32_update(crc, block, 0xC4);
         crc = crc32_update(crc, block + 0xCA, n - 0xCA);
      }
      else
         crc = crc32_update(crc, block, n);
      left -= n;
   }
   bhc.crc = ~crc;
}

static void free_batch(struct bhc_request *batch, size_t size)
{
   size_t i;
   for (i = 0; i < size; i++)
   {
      free(batch[i].data);
      free(batch[i].text);
      free(batch[i].result);
   }
   free(batch);
}

static const char *get_string(struct json_object *obj, const char *key)
{
   struct json_object *field;
   if (!json_object_object_get_ex(obj, key, &field))
      return NULL;
   return json_object_get_string(field);
}

static void parse_request(struct bhc_request *request, struct json_object *obj)
{
   struct json_object *field;
   const char *type, *domain, *message, *data, *data_field = NULL;
   size_t i;
   request->domain = D_NONE;
   if (!json_object_is_type(obj, json_type_object))
   {
      request->error = "Request is not an object";
      return;
   }
   type = get_string(obj, "type");
   if (!type)
      type = "";
   for (i = 1; i < sizeof(bhc_types) / sizeof(*bhc_types); i++)
   {
      if (!strcmp(type, bhc_types[i].request))
      {
         request->type = (enum bhc_type)i;
         break;
      }
   }
   if (request->type == BHC_UNKNOWN)
   {
      snprintf(request->error_buffer, sizeof(request->error_buffer), "Unknown command: %s", type);
      request->error = request->error_buffer;
      return;
   }
   domain = get_string(obj, "domain");
   if (domain)
   {
      strncpy(request->domain_name, domain, sizeof(request->domain_name) - 1);
      for (i = 0; i < sizeof(bhc_domains) / sizeof(*bhc_domains); i++)
      {
         if (!strcmp(domain, bhc_domains[i].name))
         {
            request->domain = bhc_domains[i].id;
            break;
         }
      }
   }
   if (json_object_object_get_ex(obj, "address", &field))
      request->address = json_object_get_int64(field);
   if (json_object_object_get_ex(obj, "size", &field))
      request->size = json_object_get_int64(field);
   message = get_string(obj, "message");
   if (message)
      request->text = strdup(message);
   if (request->type == BHC_GUARD)
      data_field = "expected_data";
   else if (request->type == BHC_WRITE)
      data_field = "value";
   data = data_field ? get_string(obj, data_field) : NULL;
   if (data)
   {
      request->data = b64_decode(data, &request->data_size);
      if (!request->data)
         request->error = "Invalid base64 data";
   }
}

static u32 domain_size(int domain)
{
   switch (domain)
   {
      case D_BUS:    return 0x10000000;
      case D_BIOS:   return 0x4000;
      case D_ROM:    return gamepak_size;
      case D_EWRAM:  return 0x40000;
      case D_IWRAM:  return 0x8000;
      case D_WRAM:   return 0x48000;
      case D_VRAM:   return 0x18000;
      case D_PALRAM: return 0x400;
      case D_OAM:    return 0x400;
      case D_SRAM:   return gpsp_backup_size() ? gpsp_backup_size() : 0x20000;
   }
   return 0;
}

static u8 domain_read8(int domain, u32 address)
{
   u32 size = domain_size(domain);
   if (size)
      address %= size;
   switch (domain)
   {
      case D_BUS:    return read_memory8(address);
      case D_BIOS:   return bios_rom[address];
      case D_ROM:    return read_memory8(0x08000000 + address);
      case D_EWRAM:  return ewram[address];
      case D_IWRAM:  return iwram[0x8000 + address];
      case D_WRAM:   return address < 0x40000 ? ewram[address] : iwram[0x8000 + address - 0x40000];
      case D_VRAM:   return vram[address];
      case D_PALRAM: return ((const u8*)palette_ram)[address];
      case D_OAM:    return ((const u8*)oam_ram)[address];
      case D_SRAM:   return gamepak_backup[address];
   }
   return 0;
}

/* Palette, VRAM and OAM take 16-bit writes, so one byte is merged into its halfword */
static void bus_write8(u32 address, u8 value)
{
   switch (address >> 24)
   {
      case 0x02:
      case 0x03:
         write_memory8(address, value);
         bhc.ram_written = true;
         break;
      case 0x05:
      case 0x06:
      case 0x07:
      {
         u32 half = read_memory16(address & ~1);
         half = address & 1 ? (half & 0x00FF) | (value << 8) : (half & 0xFF00) | value;
         write_memory16(address & ~1, half);
         break;
      }
      default:
         write_memory8(address, value);
         break;
   }
}

static void domain_write8(int domain, u32 address, u8 value)
{
   u32 size = domain_size(domain);
   if (size)
      address %= size;
   switch (domain)
   {
      case D_BUS:    bus_write8(address, value); break;
      case D_EWRAM:  bus_write8(0x02000000 + address, value); break;
      case D_IWRAM:  bus_write8(0x03000000 + address, value); break;
      case D_WRAM:
         bus_write8(address < 0x40000 ? 0x02000000 + address : 0x03000000 + address - 0x40000, value);
         break;
      case D_VRAM:   bus_write8(0x06000000 + address, value); break;
      case D_PALRAM: bus_write8(0x05000000 + address, value); break;
      case D_OAM:    bus_write8(0x07000000 + address, value); break;
      case D_SRAM:   gamepak_backup[address] = value; break;
      default:       break;
   }
}

static void run_request(struct bhc_request *request)
{
   u32 i;
   switch (request->type)
   {
      case BHC_MEMORY_SIZE:
      case BHC_GUARD:
      case BHC_READ:
      case BHC_WRITE:
         if (request->domain == D_NONE)
         {
            snprintf(request->error_buffer, sizeof(request->error_buffer), "Unknown memory domain: %s", request->domain_name);
            request->error = request->error_buffer;
            return;
         }
         break;
      default:
         break;
   }

   switch (request->type)
   {
      case BHC_UNKNOWN:
      case BHC_PING:
      case BHC_SYSTEM:
      case BHC_PREFERRED_CORES:
      case BHC_SET_MESSAGE_INTERVAL:
         break;
      case BHC_HASH:
         request->value = bhc.crc;
         break;
      case BHC_MEMORY_SIZE:
         request->value = domain_size(request->domain);
         break;
      case BHC_GUARD:
         request->guard_passed = true;
         for (i = 0; i < request->data_size; i++)
         {
            if (domain_read8(request->domain, request->address + i) != request->data[i])
            {
               request->guard_passed = false;
               break;
            }
         }
         break;
      case BHC_LOCK:
         bhc.locked = true;
         break;
      case BHC_UNLOCK:
         bhc.locked = false;
         break;
      case BHC_READ:
         request->result = (u8*)malloc(request->size ? request->size : 1);
         for (i = 0; i < request->size; i++)
            request->result[i] = domain_read8(request->domain, request->address + i);
         break;
      case BHC_WRITE:
         for (i = 0; i < request->data_size; i++)
            domain_write8(request->domain, request->address + i, request->data[i]);
         break;
      case BHC_DISPLAY_MESSAGE:
         snprintf(bhc.message, sizeof(bhc.message), "%s", request->text ? request->text : "");
         break;
   }
}

static void run_batch(void)
{
   bool failed_guard = false;
   size_t i;
   for (i = 0; i < bhc.batch_size; i++)
   {
      struct bhc_request *request = &bhc.batch[i];
      if (failed_guard)
      {
         request->skipped = true;
         continue;
      }
      if (request->error)
         continue;
      run_request(request);
      if (request->type == BHC_GUARD && !request->error && !request->guard_passed)
         failed_guard = true;
   }
}

void bhc_frame(void)
{
   u64 deadline;
   if (bhc.state != BHC_RUNNING)
      return;
   LightLock_Lock(&bhc.lock);
   deadline = osGetTime() + BHC_TIMEOUT_MS;
   for (;;)
   {
      if (bhc.batch_pending)
      {
         run_batch();
         bhc.batch_pending = false;
         CondVar_Broadcast(&bhc.batch_done);
         deadline = osGetTime() + BHC_TIMEOUT_MS;
      }
      if (!bhc.locked || !bhc.connected || bhc.stop)
         break;
      if (osGetTime() >= deadline)
      {
         bhc.locked = false;
         break;
      }
      CondVar_WaitTimeout(&bhc.batch_ready, &bhc.lock, BHC_WAIT_SLICE_NS);
   }
   LightLock_Unlock(&bhc.lock);
   if (bhc.ram_written)
   {
      bhc.ram_written = false;
      flush_translation_cache_ram_after_interp();
   }
}

static void format_response(struct bhc_request *batch, size_t size)
{
   const struct bhc_request *failed_guard = NULL;
   size_t i;
   bhc.out_length = 0;
   out_append("[");
   for (i = 0; i < size; i++)
   {
      const struct bhc_request *request = &batch[i];
      if (request->skipped)
         request = failed_guard;
      if (i)
         out_append(",");
      if (request->error)
      {
         out_append("{\"type\":\"ERROR\",\"err\":");
         out_string(request->error);
         out_append("}");
         continue;
      }
      out_append("{\"type\":\"");
      out_append(bhc_types[request->type].response);
      out_append("\"");
      switch (request->type)
      {
         case BHC_SYSTEM:
            out_append(",\"value\":\"GBA\"");
            break;
         case BHC_PREFERRED_CORES:
            out_append(",\"value\":{}");
            break;
         case BHC_HASH:
            out_printf(",\"value\":\"%08lx\"", (unsigned long)request->value);
            break;
         case BHC_MEMORY_SIZE:
            out_printf(",\"value\":%llu", (unsigned long long)request->value);
            break;
         case BHC_GUARD:
            out_printf(",\"address\":%lu,\"value\":%s", (unsigned long)request->address,
                       request->guard_passed ? "true" : "false");
            if (!request->guard_passed)
               failed_guard = request;
            break;
         case BHC_READ:
            out_append(",\"value\":");
            out_base64(request->result, request->size);
            break;
         default:
            break;
      }
      out_append("}");
   }
   out_append("]\n");
}

static bool would_block(void)
{
   return errno == EAGAIN || errno == EWOULDBLOCK;
}

static bool send_all(const char *data, size_t size)
{
   int waited = 0;
   while (size)
   {
      struct pollfd p;
      ssize_t sent = send(bhc.client, data, size, 0);
      if (sent > 0)
      {
         data += sent;
         size -= sent;
         waited = 0;
         continue;
      }
      if (sent < 0 && !would_block())
         return false;
      if (waited >= BHC_TIMEOUT_MS || bhc.stop)
         return false;
      p.fd = bhc.client;
      p.events = POLLOUT;
      p.revents = 0;
      poll(&p, 1, BHC_POLL_MS);
      waited += BHC_POLL_MS;
   }
   return true;
}

static bool submit_batch(struct bhc_request *batch, size_t size)
{
   bool done;
   LightLock_Lock(&bhc.lock);
   bhc.batch = batch;
   bhc.batch_size = size;
   bhc.batch_pending = true;
   CondVar_Broadcast(&bhc.batch_ready);
   while (bhc.batch_pending && !bhc.stop)
      CondVar_WaitTimeout(&bhc.batch_done, &bhc.lock, BHC_WAIT_SLICE_NS);
   done = !bhc.batch_pending;
   bhc.batch_pending = false;
   bhc.batch = NULL;
   bhc.batch_size = 0;
   LightLock_Unlock(&bhc.lock);
   return done;
}

static bool handle_line(char *line)
{
   struct json_object *root;
   struct bhc_request *batch;
   size_t size, i;
   bool ok;
   if (!strcmp(line, "VERSION"))
      return send_all(BHC_SCRIPT_VERSION "\n", strlen(BHC_SCRIPT_VERSION) + 1);

   root = json_tokener_parse(line);
   if (!root || !json_object_is_type(root, json_type_array))
   {
      json_object_put(root);
      return false;
   }
   size = json_object_array_length(root);
   batch = (struct bhc_request*)calloc(size ? size : 1, sizeof(*batch));
   for (i = 0; i < size; i++)
      parse_request(&batch[i], json_object_array_get_idx(root, i));
   json_object_put(root);

   ok = submit_batch(batch, size);
   if (ok)
   {
      format_response(batch, size);
      ok = send_all(bhc.out, bhc.out_length);
   }
   free_batch(batch, size);
   return ok;
}

static bool receive(void)
{
   size_t start = 0;
   for (;;)
   {
      ssize_t received;
      if (bhc.in_capacity - bhc.in_length < BHC_RECV_CHUNK + 1)
      {
         bhc.in_capacity = bhc.in_capacity ? bhc.in_capacity * 2 : BHC_RECV_CHUNK * 2;
         bhc.in = (char*)realloc(bhc.in, bhc.in_capacity);
      }
      received = recv(bhc.client, &bhc.in[bhc.in_length], BHC_RECV_CHUNK, 0);
      if (received > 0)
      {
         bhc.in_length += received;
         continue;
      }
      if (received < 0 && would_block())
         break;
      return false;
   }

   for (;;)
   {
      char *newline = (char*)memchr(&bhc.in[start], '\n', bhc.in_length - start);
      size_t end;
      if (!newline)
         break;
      *newline = '\0';
      end = newline - bhc.in;
      if (end > start && bhc.in[end - 1] == '\r')
         bhc.in[end - 1] = '\0';
      if (bhc.in[start] && !handle_line(&bhc.in[start]))
         return false;
      start = end + 1;
   }
   memmove(bhc.in, &bhc.in[start], bhc.in_length - start);
   bhc.in_length -= start;
   return true;
}

static void drop_client(void)
{
   close(bhc.client);
   bhc.client = -1;
   bhc.in_length = 0;
   LightLock_Lock(&bhc.lock);
   bhc.connected = false;
   bhc.locked = false;
   CondVar_Broadcast(&bhc.batch_ready);
   LightLock_Unlock(&bhc.lock);
}

static void close_listener(void)
{
   close(bhc.listener);
   bhc.listener = -1;
   bhc.port = 0;
}

static bool open_listener(void)
{
   u32 addr = (u32)gethostid();
   int port;
   bhc.addr = addr;
   if (!addr || addr == 0xFFFFFFFF)
      return false;
   for (port = BHC_PORT_FIRST; port < BHC_PORT_FIRST + BHC_PORT_COUNT; port++)
   {
      struct sockaddr_in bind_info;
      int one = 1;
      int s = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
      if (s < 0)
         return false;
      setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
      memset(&bind_info, 0, sizeof(bind_info));
      bind_info.sin_family = AF_INET;
      bind_info.sin_port = htons(port);
      bind_info.sin_addr.s_addr = addr;
      if (bind(s, (struct sockaddr*)&bind_info, sizeof(bind_info)) < 0 || listen(s, 1) < 0)
      {
         close(s);
         continue;
      }
      bhc.listener = s;
      bhc.port = port;
      return true;
   }
   return false;
}

static void accept_client(void)
{
   struct sockaddr_in addr;
   socklen_t len = sizeof(addr);
   struct pollfd p;
   int c, one = 1, r;
   p.fd = bhc.listener;
   p.events = POLLIN;
   p.revents = 0;
   r = poll(&p, 1, BHC_POLL_MS);
   if (r < 0 || (r > 0 && (p.revents & (POLLERR | POLLHUP | POLLNVAL))))
   {
      close_listener();
      return;
   }
   if (r == 0 || !(p.revents & POLLIN))
      return;
   c = accept(bhc.listener, (struct sockaddr*)&addr, &len);
   if (c < 0)
      return;
   fcntl(c, F_SETFL, fcntl(c, F_GETFL, 0) | O_NONBLOCK);
   setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
   close_listener();
   bhc.client = c;
   LightLock_Lock(&bhc.lock);
   bhc.connected = true;
   LightLock_Unlock(&bhc.lock);
}

static void network_thread(void *arg)
{
   int idle = 0;
   if (!bhc.hashed)
   {
      hash_rom();
      bhc.hashed = true;
   }
   svcSetThreadPriority(CUR_THREAD_HANDLE, (s32)(intptr_t)arg);
   while (!bhc.stop)
   {
      if (bhc.client < 0)
      {
         if (bhc.listener < 0 && !open_listener())
         {
            int i;
            for (i = 0; i < 20 && !bhc.stop; i++)
               svcSleepThread(BHC_WAIT_SLICE_NS);
            continue;
         }
         accept_client();
         idle = 0;
         continue;
      }

      {
         struct pollfd p;
         int result;
         p.fd = bhc.client;
         p.events = POLLIN;
         p.revents = 0;
         result = poll(&p, 1, BHC_POLL_MS);
         if (result < 0)
            drop_client();
         else if (result > 0)
         {
            idle = 0;
            if (!receive())
               drop_client();
         }
         else
         {
            idle += BHC_POLL_MS;
            if (idle >= BHC_TIMEOUT_MS)
               drop_client();
         }
      }
   }
   if (bhc.client >= 0)
   {
      close(bhc.client);
      bhc.client = -1;
   }
   if (bhc.listener >= 0)
      close_listener();
}

void bhc_start(void)
{
   s32 prio = 0x30, low, high;
   if (bhc.state != BHC_OFF)
      return;
   bhc.listener = bhc.client = -1;
   bhc.stop = bhc.connected = bhc.hashed = false;
   bhc.locked = bhc.batch_pending = bhc.ram_written = false;
   bhc.addr = 0;
   bhc.port = 0;
   bhc.message[0] = '\0';
   bhc.state = BHC_NET_FAILED;
   if (R_FAILED(net_acquire()))
      return;
   LightLock_Init(&bhc.lock);
   CondVar_Init(&bhc.batch_ready);
   CondVar_Init(&bhc.batch_done);
   if (gamepak_must_swap())
   {
      hash_header();
      bhc.hashed = true;
   }
   svcGetThreadPriority(&prio, CUR_THREAD_HANDLE);
   /* below the game while hashing the ROM, then above it so requests aren't starved */
   low = prio < 0x3F ? prio + 1 : prio;
   high = prio > 0x18 ? prio - 1 : prio;
   bhc.thread = threadCreate(network_thread, (void*)(intptr_t)high, 0x8000, low, -2, false);
   if (!bhc.thread)
   {
      net_release();
      return;
   }
   bhc.state = BHC_RUNNING;
}

void bhc_stop(void)
{
   if (bhc.state == BHC_RUNNING)
   {
      LightLock_Lock(&bhc.lock);
      bhc.stop = true;
      CondVar_Broadcast(&bhc.batch_ready);
      CondVar_Broadcast(&bhc.batch_done);
      LightLock_Unlock(&bhc.lock);
      threadJoin(bhc.thread, U64_MAX);
      threadFree(bhc.thread);
      bhc.thread = NULL;
      net_release();
   }
   bhc.state = BHC_OFF;
   bhc.connected = false;
   free(bhc.in);
   free(bhc.out);
   bhc.in = bhc.out = NULL;
   bhc.in_length = bhc.in_capacity = bhc.out_length = bhc.out_capacity = 0;
}

bool bhc_running(void)
{
   return bhc.state != BHC_OFF;
}

void bhc_status(char *out, size_t n)
{
   u32 a = bhc.addr;
   int port = bhc.port;
   if (bhc.state == BHC_OFF)
      snprintf(out, n, "%s", "");
   else if (bhc.state == BHC_NET_FAILED)
      snprintf(out, n, "Archipelago: network failed");
   else if (bhc.connected)
      snprintf(out, n, "Archipelago: connected");
   else if (port)
      snprintf(out, n, "Archipelago: waiting on %lu.%lu.%lu.%lu:%d", (unsigned long)(a & 0xFF),
               (unsigned long)((a >> 8) & 0xFF), (unsigned long)((a >> 16) & 0xFF), (unsigned long)(a >> 24), port);
   else if (bhc.hashed && (!a || a == 0xFFFFFFFF))
      snprintf(out, n, "Archipelago: no Wi-Fi");
   else
      snprintf(out, n, "Archipelago: starting");
}

void bhc_message(char *out, size_t n)
{
   if (bhc.state != BHC_RUNNING)
   {
      snprintf(out, n, "%s", "");
      return;
   }
   LightLock_Lock(&bhc.lock);
   snprintf(out, n, "%s", bhc.message);
   LightLock_Unlock(&bhc.lock);
}

#else

void bhc_start(void) {}
void bhc_stop(void) {}
void bhc_frame(void) {}
bool bhc_running(void) { return false; }
void bhc_status(char *out, size_t n) { snprintf(out, n, "%s", ""); }
void bhc_message(char *out, size_t n) { snprintf(out, n, "%s", ""); }

#endif
