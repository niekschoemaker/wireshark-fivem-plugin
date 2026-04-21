/* packet-fivem.cpp
 * Wireshark dissector plugin for the FiveM/CitizenFX ENet-based network protocol.
 * Converted from Lua to C++.
 *
 * Registers on UDP ports 30120, 30126, 30095.
 */

#ifdef __cplusplus
extern "C" {
#endif

#include "config.h"
#include <epan/packet.h>
#include <epan/proto.h>

#ifdef __cplusplus
}
#endif

#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

/* ---------------------------------------------------------------------------
 * Forward declarations (C linkage so the generated plugin.c / standalone
 * entry‑point can call them).
 * ----------------------------------------------------------------------- */
extern "C" {
    void proto_register_fivem(void);
    void proto_reg_handoff_fivem(void);
}

/* ---------------------------------------------------------------------------
 * Constants
 * ----------------------------------------------------------------------- */

/* Header masks (applied to the first 2 bytes, big‑endian) */
#define MASK_HEADER_FLAG     0xC000
#define MASK_HEADER_SESSION  0x3000
#define MASK_COMPRESSED      0x4000
#define MASK_SENT_TIME       0x8000
#define MASK_PEER_ID         0x0FFF   /* ~(HEADER_FLAG | HEADER_SESSION) & 0xFFFF */

/* Command‑byte masks */
#define MASK_COMMAND         0x0F
#define MASK_ACK_FLAG        0x80
#define MASK_UNSEQ_FLAG      0x40

/* ENet command codes */
enum {
    ENET_CMD_NONE                     = 0,
    ENET_CMD_ACKNOWLEDGE              = 1,
    ENET_CMD_CONNECT                  = 2,
    ENET_CMD_VERIFY_CONNECT           = 3,
    ENET_CMD_DISCONNECT               = 4,
    ENET_CMD_PING                     = 5,
    ENET_CMD_SEND_RELIABLE            = 6,
    ENET_CMD_SEND_UNRELIABLE          = 7,
    ENET_CMD_SEND_FRAGMENT            = 8,
    ENET_CMD_SEND_UNSEQUENCED         = 9,
    ENET_CMD_BANDWIDTH_LIMIT          = 10,
    ENET_CMD_THROTTLE_CONFIGURE       = 11,
    ENET_CMD_SEND_UNRELIABLE_FRAGMENT = 12,
    ENET_CMD_COUNT                    = 13
};

/* ---------------------------------------------------------------------------
 * HashRageString – identical to the Lua implementation.
 * All arithmetic wraps at 32 bits, matching Lua's bit‑library behaviour.
 * ----------------------------------------------------------------------- */
static uint32_t hash_rage_string(const char *str)
{
    uint32_t hash = 0;
    for (size_t i = 0; str[i]; i++) {
        hash += static_cast<uint8_t>(str[i]);
        hash += (hash << 10);
        hash ^= (hash >> 6);
    }
    hash += (hash << 3);
    hash ^= (hash >> 11);
    hash += (hash << 15);
    return hash;
}

/* ---------------------------------------------------------------------------
 * Message‑type table (name → hash, populated at registration time)
 * ----------------------------------------------------------------------- */
struct msg_type_entry { const char *name; uint32_t hash; };

static msg_type_entry msg_type_table[] = {
    { "msgConVars",           0 },
    { "msgConfirm",           0 },
    { "msgEnd",               0 },
    { "msgEntityCreate",      0 },
    { "msgNetGameEvent",      0 },
    { "msgNetGameEventV2",      0 },
    { "msgObjectIds",         0 },
    { "msgPackedAcks",        0 },
    { "msgPackedClones",      0 },
    { "msgPaymentRequest",    0 },
    { "msgRequestObjectIds",  0 },
    { "msgResStart",          0 },
    { "msgResStop",           0 },
    { "msgRoute",             0 },
    { "msgRpcEntityCreation", 0 },
    { "msgRpcNative",         0 },
    { "msgServerCommand",     0 },
    { "msgServerEvent",       0 },
    { "msgTimeSync",          0 },
    { "msgTimeSyncReq",       0 },
    { "msgWorldGrid",         0 },
    { "msgFrame",             0 },
    { "msgIHost",             0 },
    { "msgIQuit",             0 },
    { "gameStateAck",         0 },
    { "gameStateNAck",        0 },
    { "msgNetEvent",          0 },
    { "msgHeHost",            0 },
    { "ccack",                0 },
    { "netClones",            0 },
    { "msgWorldGrid3",        0 },
    { "msgReassembledEvent",  0 },
    { "msgReassembledEventV2", 0 },
    { "msgStateBag",          0 },
    { "msgStateBagV2",          0 },
    { "msgArrayUpdate",       0 },
    { NULL,                   0 }
};

#define MAX_MSG_TYPES 64
static value_string msg_type_vs[MAX_MSG_TYPES];

/* Cached hashes for fast comparison in the dissector hot path */
static uint32_t HASH_msgPackedClones;
static uint32_t HASH_msgRpcNative;
static uint32_t HASH_msgReassembledEvent;
static uint32_t HASH_msgReassembledEventV2;
static uint32_t HASH_msgServerEvent;
static uint32_t HASH_msgNetEvent;
static uint32_t HASH_msgNetGameEvent;

static void init_msg_types(void)
{
    int idx = 0;
    for (int i = 0; msg_type_table[i].name; i++) {
        msg_type_table[i].hash = hash_rage_string(msg_type_table[i].name);
        msg_type_vs[idx].value  = msg_type_table[i].hash;
        msg_type_vs[idx].strptr = msg_type_table[i].name;
        idx++;
    }
    msg_type_vs[idx].value  = 0;
    msg_type_vs[idx].strptr = NULL;

    HASH_msgPackedClones     = hash_rage_string("msgPackedClones");
    HASH_msgRpcNative        = hash_rage_string("msgRpcNative");
    HASH_msgReassembledEvent  = hash_rage_string("msgReassembledEvent");
    HASH_msgReassembledEventV2 = hash_rage_string("msgReassembledEventV2");
    HASH_msgServerEvent      = hash_rage_string("msgServerEvent");
    HASH_msgNetEvent         = hash_rage_string("msgNetEvent");
    HASH_msgNetGameEvent     = hash_rage_string("msgNetGameEvent");
}

/* ---------------------------------------------------------------------------
 * value_string tables
 * ----------------------------------------------------------------------- */
static const value_string command_type_vs[] = {
    { 0,  "ENET_PROTOCOL_COMMAND_NONE" },
    { 1,  "ENET_PROTOCOL_COMMAND_ACKNOWLEDGE" },
    { 2,  "ENET_PROTOCOL_COMMAND_CONNECT" },
    { 3,  "ENET_PROTOCOL_COMMAND_VERIFY_CONNECT" },
    { 4,  "ENET_PROTOCOL_COMMAND_DISCONNECT" },
    { 5,  "ENET_PROTOCOL_COMMAND_PING" },
    { 6,  "ENET_PROTOCOL_COMMAND_SEND_RELIABLE" },
    { 7,  "ENET_PROTOCOL_COMMAND_SEND_UNRELIABLE" },
    { 8,  "ENET_PROTOCOL_COMMAND_SEND_FRAGMENT" },
    { 9,  "ENET_PROTOCOL_COMMAND_SEND_UNSEQUENCED" },
    { 10, "ENET_PROTOCOL_COMMAND_BANDWIDTH_LIMIT" },
    { 11, "ENET_PROTOCOL_COMMAND_THROTTLE_CONFIGURE" },
    { 12, "ENET_PROTOCOL_COMMAND_SEND_UNRELIABLE_FRAGMENT" },
    { 13, "ENET_PROTOCOL_COMMAND_COUNT" },
    { 0,  NULL }
};

static const value_string game_event_type_vs[] = {
    {  0, "OBJECT_ID_FREED_EVENT" },
    {  1, "OBJECT_ID_REQUEST_EVENT" },
    {  2, "ARRAY_DATA_VERIFY_EVENT" },
    {  3, "SCRIPT_ARRAY_DATA_VERIFY_EVENT" },
    {  4, "REQUEST_CONTROL_EVENT" },
    {  5, "GIVE_CONTROL_EVENT" },
    {  6, "WEAPON_DAMAGE_EVENT" },
    {  7, "REQUEST_PICKUP_EVENT" },
    {  8, "REQUEST_MAP_PICKUP_EVENT" },
    {  9, "GAME_CLOCK_EVENT" },
    { 10, "GAME_WEATHER_EVENT" },
    { 11, "RESPAWN_PLAYER_PED_EVENT" },
    { 12, "GIVE_WEAPON_EVENT" },
    { 13, "REMOVE_WEAPON_EVENT" },
    { 14, "REMOVE_ALL_WEAPONS_EVENT" },
    { 15, "VEHICLE_COMPONENT_CONTROL_EVENT" },
    { 16, "FIRE_EVENT" },
    { 17, "EXPLOSION_EVENT" },
    { 18, "START_PROJECTILE_EVENT" },
    { 19, "UPDATE_PROJECTILE_TARGET_EVENT" },
    { 20, "REMOVE_PROJECTILE_ENTITY_EVENT" },
    { 21, "BREAK_PROJECTILE_TARGET_LOCK_EVENT" },
    { 22, "ALTER_WANTED_LEVEL_EVENT" },
    { 23, "CHANGE_RADIO_STATION_EVENT" },
    { 24, "RAGDOLL_REQUEST_EVENT" },
    { 25, "PLAYER_TAUNT_EVENT" },
    { 26, "PLAYER_CARD_STAT_EVENT" },
    { 27, "DOOR_BREAK_EVENT" },
    { 28, "SCRIPTED_GAME_EVENT" },
    { 29, "REMOTE_SCRIPT_INFO_EVENT" },
    { 30, "REMOTE_SCRIPT_LEAVE_EVENT" },
    { 31, "MARK_AS_NO_LONGER_NEEDED_EVENT" },
    { 32, "CONVERT_TO_SCRIPT_ENTITY_EVENT" },
    { 33, "SCRIPT_WORLD_STATE_EVENT" },
    { 34, "CLEAR_AREA_EVENT" },
    { 35, "CLEAR_RECTANGLE_AREA_EVENT" },
    { 36, "NETWORK_REQUEST_SYNCED_SCENE_EVENT" },
    { 37, "NETWORK_START_SYNCED_SCENE_EVENT" },
    { 38, "NETWORK_STOP_SYNCED_SCENE_EVENT" },
    { 39, "NETWORK_UPDATE_SYNCED_SCENE_EVENT" },
    { 40, "INCIDENT_ENTITY_EVENT" },
    { 41, "GIVE_PED_SCRIPTED_TASK_EVENT" },
    { 42, "GIVE_PED_SEQUENCE_TASK_EVENT" },
    { 43, "NETWORK_CLEAR_PED_TASKS_EVENT" },
    { 44, "NETWORK_START_PED_ARREST_EVENT" },
    { 45, "NETWORK_START_PED_UNCUFF_EVENT" },
    { 46, "NETWORK_SOUND_CAR_HORN_EVENT" },
    { 47, "NETWORK_ENTITY_AREA_STATUS_EVENT" },
    { 48, "NETWORK_GARAGE_OCCUPIED_STATUS_EVENT" },
    { 49, "PED_CONVERSATION_LINE_EVENT" },
    { 50, "SCRIPT_ENTITY_STATE_CHANGE_EVENT" },
    { 51, "NETWORK_PLAY_SOUND_EVENT" },
    { 52, "NETWORK_STOP_SOUND_EVENT" },
    { 53, "NETWORK_PLAY_AIRDEFENSE_FIRE_EVENT" },
    { 54, "NETWORK_BANK_REQUEST_EVENT" },
    { 55, "REQUEST_DOOR_EVENT" },
    { 56, "NETWORK_TRAIN_REPORT_EVENT" },
    { 57, "NETWORK_TRAIN_REQUEST_EVENT" },
    { 58, "NETWORK_INCREMENT_STAT_EVENT" },
    { 59, "MODIFY_VEHICLE_LOCK_WORD_STATE_DATA" },
    { 60, "MODIFY_PTFX_WORD_STATE_DATA_SCRIPTED_EVOLVE_EVENT" },
    { 61, "REQUEST_PHONE_EXPLOSION_EVENT" },
    { 62, "REQUEST_DETACHMENT_EVENT" },
    { 63, "KICK_VOTES_EVENT" },
    { 64, "GIVE_PICKUP_REWARDS_EVENT" },
    { 65, "NETWORK_CRC_HASH_CHECK_EVENT" },
    { 66, "BLOW_UP_VEHICLE_EVENT" },
    { 67, "NETWORK_SPECIAL_FIRE_EQUIPPED_WEAPON" },
    { 68, "NETWORK_RESPONDED_TO_THREAT_EVENT" },
    { 69, "NETWORK_SHOUT_TARGET_POSITION" },
    { 70, "VOICE_DRIVEN_MOUTH_MOVEMENT_FINISHED_EVENT" },
    { 71, "PICKUP_DESTROYED_EVENT" },
    { 72, "UPDATE_PLAYER_SCARS_EVENT" },
    { 73, "NETWORK_CHECK_EXE_SIZE_EVENT" },
    { 74, "NETWORK_PTFX_EVENT" },
    { 75, "NETWORK_PED_SEEN_DEAD_PED_EVENT" },
    { 76, "REMOVE_STICKY_BOMB_EVENT" },
    { 77, "NETWORK_CHECK_CODE_CRCS_EVENT" },
    { 78, "INFORM_SILENCED_GUNSHOT_EVENT" },
    { 79, "PED_PLAY_PAIN_EVENT" },
    { 80, "CACHE_PLAYER_HEAD_BLEND_DATA_EVENT" },
    { 81, "REMOVE_PED_FROM_PEDGROUP_EVENT" },
    { 82, "REPORT_MYSELF_EVENT" },
    { 83, "REPORT_CASH_SPAWN_EVENT" },
    { 84, "ACTIVATE_VEHICLE_SPECIAL_ABILITY_EVENT" },
    { 85, "BLOCK_WEAPON_SELECTION" },
    { 86, "NETWORK_CHECK_CATALOG_CRC" },
    {  0, NULL }
};

/* ---------------------------------------------------------------------------
 * Protocol & field handles
 * ----------------------------------------------------------------------- */
static int proto_fivem = -1;

/* Header fields */
static int hf_peer_id             = -1;
static int hf_session_id          = -1;
static int hf_flags               = -1;
static int hf_flag_compressed     = -1;
static int hf_flag_sent_time      = -1;
static int hf_sent_time           = -1;

/* Per‑command fields */
static int hf_command             = -1;
static int hf_flag_ack            = -1;
static int hf_flag_unseq          = -1;
static int hf_channel             = -1;
static int hf_reliable_seq        = -1;

/* Payload fields */
static int hf_data_length         = -1;
static int hf_data                = -1;
static int hf_unreliable_seq      = -1;

/* FiveM message fields */
static int hf_msg_type            = -1;
static int hf_packed_clones_data  = -1;

/* Acknowledge */
static int hf_ack_reliable_seq    = -1;
static int hf_ack_sent_time       = -1;

/* RPC Native */
static int hf_game_hash           = -1;
static int hf_resource_hash       = -1;

/* Latent / reassembled event */
static int hf_latent_event_id     = -1;
static int hf_latent_packed       = -1;
static int hf_latent_packet_id    = -1;
static int hf_latent_total_pkts   = -1;
static int hf_latent_this_bytes   = -1;
static int hf_latent_is_ack       = -1;

/* Event name */
static int hf_event_name_size     = -1;
static int hf_event_name          = -1;
static int hf_event_name_continuation = -1;

/* Game event */
static int hf_target_player_count = -1;
static int hf_event_type          = -1;

/* Verify‑connect / connect */
static int hf_vc_out_peer_id      = -1;
static int hf_vc_in_session_id    = -1;
static int hf_vc_out_session_id   = -1;
static int hf_vc_mtu              = -1;
static int hf_vc_window_size      = -1;
static int hf_vc_channel_count    = -1;
static int hf_vc_in_bandwidth     = -1;
static int hf_vc_out_bandwidth    = -1;
static int hf_vc_throttle_int     = -1;
static int hf_vc_throttle_accel   = -1;
static int hf_vc_throttle_decel   = -1;
static int hf_vc_connect_id       = -1;

/* Event Data (reassembled) */
static int hf_event_data          = -1;

/* Subtree indices */
static gint ett_fivem             = -1;
static gint ett_fivem_packet      = -1;

/* Dissector handle */
static dissector_handle_t fivem_handle;

/* ---------------------------------------------------------------------------
 * Parsing state passed through the handler chain
 * ----------------------------------------------------------------------- */
struct parse_state {
    int      offset;
    int      packet_num;
    guint16  peer_id;
    gboolean compressed;
    gboolean has_sent_time;
    guint16  session_id;
    guint8   command;
    guint8   channel_id;
    guint16  seq_num;
};

/* ---------------------------------------------------------------------------
 * Message‑level handlers (operate on a sub‑tvb containing the message payload)
 * ----------------------------------------------------------------------- */

static void handle_rpc_native(tvbuff_t *tvb, packet_info *pinfo _U_,
                              proto_tree *subtree, int *msg_off)
{
    proto_tree_add_item(subtree, hf_game_hash, tvb, *msg_off, 8, ENC_LITTLE_ENDIAN);
    *msg_off += 8;
    proto_tree_add_item(subtree, hf_resource_hash, tvb, *msg_off, 4, ENC_LITTLE_ENDIAN);
    *msg_off += 4;
}

static constexpr guint32 LATENT_EVENT_V1_FRAGMENT_SIZE = 1024 - 1;
static constexpr guint64 FNV1A_OFFSET_BASIS_64 = 1469598103934665603ULL;
static constexpr guint64 FNV1A_PRIME_64 = 1099511628211ULL;

struct latent_event_key {
  guint64 event_id;
  guint64 flow_hash;

  bool operator==(const latent_event_key& other) const
  {
    return event_id == other.event_id && flow_hash == other.flow_hash;
  }
};

struct latent_event_state {
  guint32 name_total_bytes;
};

struct latent_event_key_hash {
  size_t operator()(const latent_event_key& key) const
  {
    return (size_t)(key.flow_hash ^ (key.event_id + 0x9E3779B97F4A7C15ULL +
                    (key.flow_hash << 6) + (key.flow_hash >> 2)));
  }
};

static std::unordered_map<latent_event_key, latent_event_state, latent_event_key_hash>
  g_latent_event_v1_state;

static guint64 fnv1a_mix_u8(guint64 hash, guint8 value)
{
  return (hash ^ value) * FNV1A_PRIME_64;
}

static guint64 fnv1a_mix_u32(guint64 hash, guint32 value)
{
  for (int index = 0; index < 4; index++)
    hash = fnv1a_mix_u8(hash, (guint8)(value >> (index * 8)));
  return hash;
}

static guint64 fnv1a_mix_address(guint64 hash, const address *addr)
{
  hash = fnv1a_mix_u32(hash, (guint32)addr->type);
  hash = fnv1a_mix_u32(hash, (guint32)addr->len);

  if (addr->data != NULL) {
    const guint8 *bytes = (const guint8 *)addr->data;
    for (int index = 0; index < addr->len; index++)
      hash = fnv1a_mix_u8(hash, bytes[index]);
  }

  return hash;
}

static latent_event_key make_latent_event_key(packet_info *pinfo, guint64 event_id)
{
  guint64 hash = FNV1A_OFFSET_BASIS_64;
  hash = fnv1a_mix_address(hash, &pinfo->src);
  hash = fnv1a_mix_u32(hash, pinfo->srcport);
  hash = fnv1a_mix_address(hash, &pinfo->dst);
  hash = fnv1a_mix_u32(hash, pinfo->destport);

  return latent_event_key{ event_id, hash };
}

static void add_event_name_chunk(proto_tree *subtree, int hf_index, tvbuff_t *tvb,
                 const guint8 *bytes, guint32 offset, guint32 length)
{
  if (length == 0)
    return;

  std::string name_chunk(reinterpret_cast<const char *>(bytes + offset), length);
  proto_tree_add_string(subtree, hf_index, tvb, (gint)offset, (gint)length,
              name_chunk.c_str());
}

/* Mirrors rl::MessageBuffer::ReadBitsSingle for up to 32 bits.
 * MessageBuffer serializes integers MSB-first within the bit stream, so a
 * byte-aligned 16-bit Write/Read behaves like network byte order. */
static bool read_message_buffer_bits32(tvbuff_t *tvb, int start, int available_bytes,
                     guint32 *bit_offset, guint8 bit_count,
                     guint32 *value_out)
{
  if (bit_count == 0 || bit_count > 32) {
    *value_out = 0;
    return bit_count == 0;
  }

  const guint32 available_bits = (available_bytes > 0) ? (guint32)(available_bytes * 8) : 0;
  if ((*bit_offset + bit_count) > available_bits) {
    *value_out = 0;
    return false;
  }

  int start_idx = start + (int)(*bit_offset / 8);
  const int shift = (int)(*bit_offset % 8);

  guint32 value = (guint8)(tvb_get_guint8(tvb, start_idx) << shift);
  start_idx++;

  if (bit_count > 8) {
    int remaining = ((bit_count - 9) / 8) + 1;
    while (remaining > 0) {
      const guint32 next_value = (guint32)(tvb_get_guint8(tvb, start_idx) << shift);
      start_idx++;
      value = next_value | (value << 8);
      remaining--;
    }
  }

  if (shift != 0) {
    const int relative_idx = start_idx - start;
    const guint8 leftover = (relative_idx < available_bytes) ? tvb_get_guint8(tvb, start_idx) : 0;
    value |= (guint8)(leftover >> (8 - shift));
  }

  value >>= (((bit_count + 7) & 0xF8) - bit_count);
  *bit_offset += bit_count;
  *value_out = value;
  return true;
}

static guint32 read_message_buffer_bytes(tvbuff_t *tvb, int start, int available_bytes,
                     guint32 *bit_offset, guint8 *bytes_out,
                     guint32 byte_count)
{
  guint32 extracted = 0;

  for (; extracted < byte_count; extracted++) {
    guint32 value = 0;
    if (!read_message_buffer_bits32(tvb, start, available_bytes, bit_offset, 8, &value)) {
      break;
    }

    bytes_out[extracted] = (guint8)value;
  }

  return extracted;
}

/* Handler for msgReassembledEvent (V1).
 *
 * Each fragment is serialised by EventPacket::Unparse into an rl::MessageBuffer
 * bit stream. Per-fragment wire layout:
 *
 *   bits   0-63  : eventId       (low uint32, then high uint32)
 *   bits  64-80  : packetIdx     (17 bits, kPacketSizeBits)
 *   bits  81-97  : totalPackets  (17 bits, kPacketSizeBits)
 *   bits  98-107 : thisBytes     (10 bits, kFragmentSizeBits)
 *   bits 108+    : fragment data (thisBytes bytes)
 *
 * TriggerEvent builds the reassembled sendPayload as:
 *   bytes 0-1             : event name length (uint16, MessageBuffer order)
 *   bytes 2..2+nameLen-1  : event name (ASCII)
 *   bytes 2+nameLen..end  : raw event argument data (memcpy, byte-aligned)
 *
 * Fragment 0 starts at the beginning of that payload. Later fragments are raw
 * continuation slices of the same payload, so decoding name continuation on
 * packetIdx > 0 requires remembering the name length from fragment 0. */
static void handle_latent_event(tvbuff_t *tvb, packet_info *pinfo,
                                proto_tree *subtree, int *msg_off)
{
    const int start = *msg_off;
    const int avail = tvb_reported_length_remaining(tvb, start);
  guint32 bit_offset = 0;
  guint32 event_id_low = 0;
  guint32 event_id_high = 0;
  guint32 packet_idx = 0;
  guint32 total_packets = 0;
  guint32 this_bytes = 0;

  if (!read_message_buffer_bits32(tvb, start, avail, &bit_offset, 32, &event_id_low) ||
    !read_message_buffer_bits32(tvb, start, avail, &bit_offset, 32, &event_id_high) ||
    !read_message_buffer_bits32(tvb, start, avail, &bit_offset, 17, &packet_idx) ||
    !read_message_buffer_bits32(tvb, start, avail, &bit_offset, 17, &total_packets) ||
    !read_message_buffer_bits32(tvb, start, avail, &bit_offset, 10, &this_bytes)) {
        if (avail > 0)
            proto_tree_add_item(subtree, hf_latent_packed, tvb, start, avail, ENC_NA);
        *msg_off = start + avail;
        return;
    }

    const guint64 event_id = ((guint64)event_id_high << 32) | event_id_low;
    const latent_event_key event_key = make_latent_event_key(pinfo, event_id);
    guint32 name_total_bytes = 0;

    proto_tree_add_uint64(subtree, hf_latent_event_id, tvb, start, 8, event_id);

    proto_tree_add_uint64(subtree, hf_latent_packet_id,  tvb, start + 8, 6, (guint64)packet_idx);
    proto_tree_add_uint  (subtree, hf_latent_total_pkts, tvb, start + 8, 6, total_packets);
    proto_tree_add_uint  (subtree, hf_latent_this_bytes, tvb, start + 8, 6, this_bytes);

    if (this_bytes == 0) {
        proto_tree_add_boolean(subtree, hf_latent_is_ack, tvb, start + 8, 6, 1);
        *msg_off = start + 14;
        return;
    }

  const guint32 available_bits = (avail > 0) ? (guint32)(avail * 8) : 0;
  const guint32 safe_bytes = (bit_offset < available_bits)
    ? (((available_bits - bit_offset) / 8) < this_bytes ? ((available_bits - bit_offset) / 8) : this_bytes)
    : 0;

  if (safe_bytes > 0) {
    guint8 *decoded_bytes = (guint8 *)wmem_alloc(pinfo->pool, safe_bytes);
    guint32 payload_bit_offset = bit_offset;
    const guint32 decoded_length = read_message_buffer_bytes(
      tvb, start, avail, &payload_bit_offset, decoded_bytes, safe_bytes);

    if (decoded_length > 0) {
      tvbuff_t *decoded_tvb = tvb_new_child_real_data(tvb, decoded_bytes,
                              (gint)decoded_length,
                              (gint)decoded_length);
      add_new_data_source(pinfo, decoded_tvb, "Decoded msgReassembledEvent fragment");

      if (packet_idx == 0 && decoded_length >= 2) {
        const guint16 name_len = tvb_get_ntohs(decoded_tvb, 0);
        name_total_bytes = 2u + (guint32)name_len;
        if (!pinfo->fd->visited) {
          if (g_latent_event_v1_state.size() > 4096)
            g_latent_event_v1_state.clear();
          g_latent_event_v1_state[event_key] = latent_event_state{ name_total_bytes };
        }

        proto_tree_add_item(subtree, hf_event_name_size, decoded_tvb, 0, 2, ENC_BIG_ENDIAN);
      } else {
        auto state_it = g_latent_event_v1_state.find(event_key);
        if (state_it != g_latent_event_v1_state.end())
          name_total_bytes = state_it->second.name_total_bytes;
      }

      const guint32 fragment_offset = packet_idx * LATENT_EVENT_V1_FRAGMENT_SIZE;
      const guint32 fragment_end = fragment_offset + decoded_length;

      if (name_total_bytes > 2 && fragment_offset < name_total_bytes && fragment_end > 2) {
        const guint32 absolute_name_start = (fragment_offset > 2u) ? fragment_offset : 2u;
        const guint32 absolute_name_end = (fragment_end < name_total_bytes) ? fragment_end : name_total_bytes;

        if (absolute_name_end > absolute_name_start) {
          const guint32 relative_name_offset = absolute_name_start - fragment_offset;
          const guint32 relative_name_length = absolute_name_end - absolute_name_start;
          add_event_name_chunk(subtree,
                               (packet_idx == 0) ? hf_event_name : hf_event_name_continuation,
                               decoded_tvb, decoded_bytes,
                               relative_name_offset, relative_name_length);
        }
      }

      if (name_total_bytes == 0)
        name_total_bytes = 2;

      if (fragment_end > name_total_bytes) {
        const guint32 absolute_data_start = (fragment_offset > name_total_bytes)
            ? fragment_offset
            : name_total_bytes;
        const guint32 relative_data_offset = absolute_data_start - fragment_offset;
        const guint32 relative_data_length = fragment_end - absolute_data_start;

        if (relative_data_length > 0)
          proto_tree_add_item(subtree, hf_latent_packed, decoded_tvb,
                              (gint)relative_data_offset,
                              (gint)relative_data_length, ENC_NA);
      }
    }
    }

  const int packet_length = 14 + (int)this_bytes;
  *msg_off = start + ((packet_length < avail) ? packet_length : avail);
}

/* Handler for msgReassembledEventV2 – uses ByteReader (plain LE byte reads).
 * Wire format after the 4-byte type hash:
 *   [0..7]  eventId       uint64 LE
 *   [8..9]  packetIdx     uint16 LE
 *   [10..11] totalPackets uint16 LE
 *   [12..]  data          raw bytes (0 bytes = ack) */
static void handle_reassembled_event_v2(tvbuff_t *tvb, packet_info *pinfo _U_,
                                        proto_tree *subtree, int *msg_off)
{
    int off = *msg_off;

    guint64 event_id = (guint64)tvb_get_letohl(tvb, off) |
                       ((guint64)tvb_get_letohl(tvb, off + 4) << 32);
    proto_tree_add_uint64(subtree, hf_latent_event_id, tvb, off, 8, event_id);
    off += 8;

    guint16 packet_idx = tvb_get_letohs(tvb, off);
    proto_tree_add_uint64(subtree, hf_latent_packet_id, tvb, off, 2, (guint64)packet_idx);
    off += 2;

    guint16 total_pkts = tvb_get_letohs(tvb, off);
    proto_tree_add_uint(subtree, hf_latent_total_pkts, tvb, off, 2, (guint32)total_pkts);
    off += 2;

    int data_len = tvb_reported_length_remaining(tvb, off);
    if (data_len <= 0) {
        proto_tree_add_boolean(subtree, hf_latent_is_ack, tvb, off, 0, 1);
    } else {
        proto_tree_add_item(subtree, hf_latent_packed, tvb, off, data_len, ENC_NA);
        off += data_len;
    }

    *msg_off = off;
}

static void handle_game_event(tvbuff_t *tvb, packet_info *pinfo _U_,
                              proto_tree *subtree, int *msg_off)
{
    int off = *msg_off;
    proto_tree_add_item(subtree, hf_target_player_count, tvb, off, 1, ENC_BIG_ENDIAN);
    off += 1;
    off += 2; /* skip 2 bytes */
    off += 1; /* isReply */
    proto_tree_add_item(subtree, hf_event_type, tvb, off, 2, ENC_LITTLE_ENDIAN);
    off += 2;
    *msg_off = off;
}

static void handle_event(tvbuff_t *tvb, packet_info *pinfo _U_,
                          proto_tree *subtree, int *msg_off)
{
    int off = *msg_off;
    guint16 name_len = tvb_get_letohs(tvb, off);
    proto_tree_add_item(subtree, hf_event_name_size, tvb, off, 2, ENC_LITTLE_ENDIAN);
    off += 2;
    if (name_len > 0 && tvb_reported_length_remaining(tvb, off) >= (int)name_len) {
        proto_tree_add_item(subtree, hf_event_name, tvb, off, name_len, ENC_ASCII);
        off += name_len;
    }
    *msg_off = off;
}

/* Dispatches based on FiveM message type */
static void handle_packet(tvbuff_t *msg_tvb, packet_info *pinfo,
                          proto_tree *tree _U_, proto_tree *subtree)
{
    int off = 0;
    guint32 msg_type = tvb_get_letohl(msg_tvb, 0);
    proto_tree_add_item(subtree, hf_msg_type, msg_tvb, 0, 4, ENC_LITTLE_ENDIAN);
    off += 4;

    if (msg_type == HASH_msgPackedClones) {
        int rem = tvb_reported_length_remaining(msg_tvb, 12);
        if (rem > 0)
            proto_tree_add_item(subtree, hf_packed_clones_data, msg_tvb, 12, rem, ENC_NA);
    } else if (msg_type == HASH_msgRpcNative) {
        handle_rpc_native(msg_tvb, pinfo, subtree, &off);
    } else if (msg_type == HASH_msgReassembledEvent) {
        handle_latent_event(msg_tvb, pinfo, subtree, &off);
    } else if (msg_type == HASH_msgReassembledEventV2) {
        handle_reassembled_event_v2(msg_tvb, pinfo, subtree, &off);
    } else if (msg_type == HASH_msgServerEvent) {
        handle_event(msg_tvb, pinfo, subtree, &off);
    } else if (msg_type == HASH_msgNetEvent) {
        off += 2; /* skip 2 bytes before event data */
        handle_event(msg_tvb, pinfo, subtree, &off);
    } else if (msg_type == HASH_msgNetGameEvent) {
        handle_game_event(msg_tvb, pinfo, subtree, &off);
    }
}

/* ---------------------------------------------------------------------------
 * ENet command handlers
 * ----------------------------------------------------------------------- */

static void handle_throttle_configure(tvbuff_t *tvb, proto_tree *subtree,
                                      parse_state &st)
{
    proto_tree_add_item(subtree, hf_vc_throttle_int,   tvb, st.offset, 4, ENC_BIG_ENDIAN);
    st.offset += 4;
    proto_tree_add_item(subtree, hf_vc_throttle_accel, tvb, st.offset, 4, ENC_BIG_ENDIAN);
    st.offset += 4;
    proto_tree_add_item(subtree, hf_vc_throttle_decel, tvb, st.offset, 4, ENC_BIG_ENDIAN);
    st.offset += 4;
}

static void handle_bandwidth_limit(tvbuff_t *tvb, proto_tree *subtree,
                                   parse_state &st)
{
    proto_tree_add_item(subtree, hf_vc_in_bandwidth,  tvb, st.offset, 4, ENC_BIG_ENDIAN);
    st.offset += 4;
    proto_tree_add_item(subtree, hf_vc_out_bandwidth, tvb, st.offset, 4, ENC_BIG_ENDIAN);
    st.offset += 4;
}

static void handle_verify_connect(tvbuff_t *tvb, packet_info *pinfo,
                                  proto_tree *subtree, parse_state &st)
{
    guint16 out_peer = tvb_get_ntohs(tvb, st.offset);
    proto_tree_add_item(subtree, hf_vc_out_peer_id,    tvb, st.offset, 2, ENC_BIG_ENDIAN);
    st.offset += 2;
    proto_tree_add_item(subtree, hf_vc_in_session_id,  tvb, st.offset, 1, ENC_BIG_ENDIAN);
    st.offset += 1;
    proto_tree_add_item(subtree, hf_vc_out_session_id, tvb, st.offset, 1, ENC_BIG_ENDIAN);
    st.offset += 1;
    proto_tree_add_item(subtree, hf_vc_mtu,            tvb, st.offset, 4, ENC_BIG_ENDIAN);
    st.offset += 4;
    proto_tree_add_item(subtree, hf_vc_window_size,    tvb, st.offset, 4, ENC_BIG_ENDIAN);
    st.offset += 4;
    proto_tree_add_item(subtree, hf_vc_channel_count,  tvb, st.offset, 4, ENC_BIG_ENDIAN);
    st.offset += 4;

    handle_bandwidth_limit(tvb, subtree, st);
    handle_throttle_configure(tvb, subtree, st);

    proto_tree_add_item(subtree, hf_vc_connect_id, tvb, st.offset, 4, ENC_BIG_ENDIAN);
    st.offset += 4;

    col_append_fstr(pinfo->cinfo, COL_INFO, " Verify Connect %u", out_peer);
}

static void handle_acknowledge(tvbuff_t *tvb, packet_info *pinfo,
                               proto_tree *subtree, parse_state &st)
{
    guint16 ack_seq = tvb_get_ntohs(tvb, st.offset);
    proto_tree_add_item(subtree, hf_ack_reliable_seq, tvb, st.offset, 2, ENC_BIG_ENDIAN);
    st.offset += 2;
    proto_tree_add_item(subtree, hf_ack_sent_time, tvb, st.offset, 2, ENC_BIG_ENDIAN);
    st.offset += 2;

    col_append_fstr(pinfo->cinfo, COL_INFO, " ACK %u", ack_seq);
}

static void handle_send_unreliable(tvbuff_t *tvb, packet_info *pinfo,
                                   proto_tree *tree, proto_tree *subtree,
                                   parse_state &st)
{
    proto_tree_add_item(subtree, hf_unreliable_seq, tvb, st.offset, 2, ENC_BIG_ENDIAN);
    st.offset += 2;

    guint16 data_len = tvb_get_ntohs(tvb, st.offset);
    proto_tree_add_item(subtree, hf_data_length, tvb, st.offset, 2, ENC_BIG_ENDIAN);
    st.offset += 2;

    proto_tree_add_item(subtree, hf_data, tvb, st.offset, data_len, ENC_NA);
    tvbuff_t *msg_tvb = tvb_new_subset_length(tvb, st.offset, data_len);
    st.offset += data_len;

    handle_packet(msg_tvb, pinfo, tree, subtree);
}

static void handle_send_reliable(tvbuff_t *tvb, packet_info *pinfo,
                                 proto_tree *tree, proto_tree *subtree,
                                 parse_state &st)
{
    guint16 data_len = tvb_get_ntohs(tvb, st.offset);
    proto_tree_add_item(subtree, hf_data_length, tvb, st.offset, 2, ENC_BIG_ENDIAN);
    st.offset += 2;

    proto_tree_add_item(subtree, hf_data, tvb, st.offset, data_len, ENC_NA);
    tvbuff_t *msg_tvb = tvb_new_subset_length(tvb, st.offset, data_len);
    st.offset += data_len;

    handle_packet(msg_tvb, pinfo, tree, subtree);
}

static void handle_unsequenced(tvbuff_t *tvb, packet_info *pinfo _U_,
                               proto_tree *subtree, parse_state &st)
{
    st.offset += 2; /* unsequenced group */

    guint16 data_len = tvb_get_ntohs(tvb, st.offset);
    proto_tree_add_item(subtree, hf_data_length, tvb, st.offset, 2, ENC_BIG_ENDIAN);
    st.offset += 2;

    proto_tree_add_item(subtree, hf_data, tvb, st.offset, data_len, ENC_NA);
    st.offset += data_len;
}

/* ---------------------------------------------------------------------------
 * Main dissector entry point
 * ----------------------------------------------------------------------- */
static int dissect_fivem(tvbuff_t *tvb, packet_info *pinfo,
                         proto_tree *tree, void *data _U_)
{
    col_set_str(pinfo->cinfo, COL_PROTOCOL, "FiveM");

    int length = tvb_reported_length(tvb);

    proto_item *ti = proto_tree_add_item(tree, proto_fivem, tvb, 0, -1, ENC_NA);
    proto_tree *fivem_tree = proto_item_add_subtree(ti, ett_fivem);

    parse_state st;
    memset(&st, 0, sizeof(st));

    /* First 2 bytes: flags + peer ID (big‑endian) */
    proto_tree_add_item(fivem_tree, hf_peer_id,         tvb, 0, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(fivem_tree, hf_flags,           tvb, 0, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(fivem_tree, hf_flag_compressed, tvb, 0, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(fivem_tree, hf_flag_sent_time,  tvb, 0, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(fivem_tree, hf_session_id,      tvb, 0, 2, ENC_BIG_ENDIAN);

    guint16 hdr = tvb_get_ntohs(tvb, 0);
    st.offset       = 2;
    st.peer_id      = hdr & MASK_PEER_ID;
    st.compressed   = (hdr & MASK_COMPRESSED) != 0;
    st.has_sent_time = (hdr & MASK_SENT_TIME) != 0;
    st.session_id   = hdr & MASK_HEADER_SESSION;

    if (st.has_sent_time) {
        proto_tree_add_item(fivem_tree, hf_sent_time, tvb, st.offset, 2, ENC_BIG_ENDIAN);
        st.offset += 2;
    }

    /* Parse ENet commands */
    while (st.offset < length) {
        st.packet_num++;

        proto_tree *pkt_tree = proto_tree_add_subtree_format(
            fivem_tree, tvb, st.offset, -1,
            ett_fivem_packet, NULL, "packet %d", st.packet_num);

        guint8 cmd_byte = tvb_get_guint8(tvb, st.offset);
        proto_tree_add_item(pkt_tree, hf_command,   tvb, st.offset, 1, ENC_BIG_ENDIAN);
        proto_tree_add_item(pkt_tree, hf_flag_ack,  tvb, st.offset, 1, ENC_BIG_ENDIAN);
        proto_tree_add_item(pkt_tree, hf_flag_unseq, tvb, st.offset, 1, ENC_BIG_ENDIAN);
        guint8 cmd = cmd_byte & MASK_COMMAND;
        st.command = cmd;
        st.offset++;

        proto_tree_add_item(pkt_tree, hf_channel, tvb, st.offset, 1, ENC_BIG_ENDIAN);
        st.channel_id = tvb_get_guint8(tvb, st.offset);
        st.offset++;

        proto_tree_add_item(pkt_tree, hf_reliable_seq, tvb, st.offset, 2, ENC_BIG_ENDIAN);
        st.seq_num = tvb_get_ntohs(tvb, st.offset);
        st.offset += 2;

        switch (cmd) {
        case ENET_CMD_SEND_RELIABLE:
            handle_send_reliable(tvb, pinfo, tree, pkt_tree, st);
            break;
        case ENET_CMD_SEND_UNRELIABLE:
            handle_send_unreliable(tvb, pinfo, tree, pkt_tree, st);
            break;
        case ENET_CMD_ACKNOWLEDGE:
            handle_acknowledge(tvb, pinfo, pkt_tree, st);
            break;
        case ENET_CMD_SEND_UNSEQUENCED:
            handle_unsequenced(tvb, pinfo, pkt_tree, st);
            break;
        case ENET_CMD_VERIFY_CONNECT:
            handle_verify_connect(tvb, pinfo, pkt_tree, st);
            break;
        case ENET_CMD_THROTTLE_CONFIGURE:
            handle_throttle_configure(tvb, pkt_tree, st);
            break;
        case ENET_CMD_BANDWIDTH_LIMIT:
            handle_bandwidth_limit(tvb, pkt_tree, st);
            break;
        default: {
            const gchar *name = val_to_str(cmd, command_type_vs, "Unknown (%d)");
            col_append_fstr(pinfo->cinfo, COL_INFO, " Command %s (Unsupported)", name);
            return length;
        }
        }
    }

    return length;
}

/* ---------------------------------------------------------------------------
 * Registration
 * ----------------------------------------------------------------------- */
extern "C" void proto_register_fivem(void)
{
    init_msg_types();

    proto_fivem = proto_register_protocol(
        "FiveM Protocol",   /* full name  */
        "FiveM",            /* short name */
        "fivem"             /* filter     */
    );

    static hf_register_info hf[] = {
        /* ---- Header ---- */
        { &hf_peer_id,
          { "Peer Id", "fivem.peerId",
            FT_UINT16, BASE_DEC, NULL, MASK_PEER_ID,
            NULL, HFILL }},
        { &hf_session_id,
          { "Session Id", "fivem.sessionId",
            FT_UINT16, BASE_DEC, NULL, MASK_HEADER_SESSION,
            NULL, HFILL }},
        { &hf_flags,
          { "Flags", "fivem.flags",
            FT_UINT16, BASE_HEX, NULL, MASK_HEADER_FLAG,
            NULL, HFILL }},
        { &hf_flag_compressed,
          { "Compressed", "fivem.flags.compressed",
            FT_BOOLEAN, 16, NULL, MASK_COMPRESSED,
            NULL, HFILL }},
        { &hf_flag_sent_time,
          { "Sent Time flag", "fivem.flags.sentTime",
            FT_BOOLEAN, 16, NULL, MASK_SENT_TIME,
            NULL, HFILL }},
        { &hf_sent_time,
          { "Sent Time", "fivem.sentTime",
            FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        /* ---- Per‑command ---- */
        { &hf_command,
          { "Command", "fivem.command",
            FT_UINT8, BASE_DEC, VALS(command_type_vs), MASK_COMMAND,
            NULL, HFILL }},
        { &hf_flag_ack,
          { "Acknowledge", "fivem.flags.acknowledge",
            FT_BOOLEAN, 8, NULL, MASK_ACK_FLAG,
            NULL, HFILL }},
        { &hf_flag_unseq,
          { "Unsequenced", "fivem.flags.unsequenced",
            FT_BOOLEAN, 8, NULL, MASK_UNSEQ_FLAG,
            NULL, HFILL }},
        { &hf_channel,
          { "Channel", "fivem.channel",
            FT_UINT8, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_reliable_seq,
          { "Reliable Sequence Number", "fivem.reliableSequenceNumber",
            FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        /* ---- Payload ---- */
        { &hf_data_length,
          { "Packet data length", "fivem.packet.dataLength",
            FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_data,
          { "Packet data", "fivem.packet.data",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},
        { &hf_unreliable_seq,
          { "Unreliable sequence number", "fivem.unreliable.sequenceNumber",
            FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        /* ---- FiveM message ---- */
        { &hf_msg_type,
          { "Message type", "fivem.msgType",
            FT_UINT32, BASE_DEC, VALS(msg_type_vs), 0x0,
            NULL, HFILL }},
        { &hf_packed_clones_data,
          { "Packed clones data", "fivem.packedClones.data",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        /* ---- Acknowledge ---- */
        { &hf_ack_reliable_seq,
          { "Acked Reliable sequence number", "fivem.ack.reliableSequenceNumber",
            FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_ack_sent_time,
          { "Acked sent time", "fivem.ack.sentTime",
            FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        /* ---- RPC Native ---- */
        { &hf_game_hash,
          { "Native game hash", "fivem.rpcNative.nativeGameHash",
            FT_UINT64, BASE_HEX, NULL, 0x0,
            NULL, HFILL }},
        { &hf_resource_hash,
          { "Resource Hash", "fivem.rpcNative.resourceHash",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        /* ---- Latent event ---- */
        { &hf_latent_event_id,
          { "Latent event ID", "fivem.latentEvent.id",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_latent_packed,
          { "Latent packed data", "fivem.latentEvent.packed",
            FT_BYTES, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},
        { &hf_latent_packet_id,
          { "Latent event packet ID", "fivem.latentEvent.packetId",
            FT_UINT64, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_latent_total_pkts,
          { "Latent event total packets", "fivem.latentEvent.totalPackets",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_latent_this_bytes,
          { "Latent event fragment size", "fivem.latentEvent.thisBytes",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_latent_is_ack,
          { "Is Ack", "fivem.latentEvent.isAck",
            FT_BOOLEAN, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        /* ---- Event ---- */
        { &hf_event_name_size,
          { "Event name size", "fivem.eventNameSize",
            FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_event_name,
          { "Event name", "fivem.eventName",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},
        { &hf_event_name_continuation,
          { "Event name continuation", "fivem.eventNameContinuation",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},

        /* ---- Game event ---- */
        { &hf_target_player_count,
          { "Target player count", "fivem.targetPlayerCount",
            FT_UINT8, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_event_type,
          { "Event Type", "fivem.eventType",
            FT_UINT16, BASE_DEC, VALS(game_event_type_vs), 0x0,
            NULL, HFILL }},

        /* ---- Verify‑connect ---- */
        { &hf_vc_out_peer_id,
          { "Outgoing peer ID", "fivem.verifyConnect.outgoingPeerId",
            FT_UINT16, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_in_session_id,
          { "Incoming Session ID", "fivem.verifyConnect.incomingSessionId",
            FT_UINT8, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_out_session_id,
          { "Outgoing Session ID", "fivem.verifyConnect.outgoingSessionId",
            FT_UINT8, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_mtu,
          { "MTU", "fivem.verifyConnect.mtu",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_window_size,
          { "Window Size", "fivem.verifyConnect.windowSize",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_channel_count,
          { "Channel Count", "fivem.verifyConnect.channelCount",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_in_bandwidth,
          { "Incoming bandwidth", "fivem.verifyConnect.incomingBandwidth",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_out_bandwidth,
          { "Outgoing bandwidth", "fivem.verifyConnect.outgoingBandwidth",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_throttle_int,
          { "Packet Throttle Interval", "fivem.verifyConnect.packetThrottleInterval",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_throttle_accel,
          { "Packet Throttle Acceleration", "fivem.verifyConnect.packetThrottleAcceleration",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_throttle_decel,
          { "Packet Throttle Deceleration", "fivem.verifyConnect.packetThrottleDeceleration",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},
        { &hf_vc_connect_id,
          { "Connect ID", "fivem.verifyConnect.connectID",
            FT_UINT32, BASE_DEC, NULL, 0x0,
            NULL, HFILL }},

        /* ---- Misc ---- */
        { &hf_event_data,
          { "Event Data", "fivem.eventData",
            FT_STRING, BASE_NONE, NULL, 0x0,
            NULL, HFILL }},
    };

    static gint *ett[] = {
        &ett_fivem,
        &ett_fivem_packet,
    };

    proto_register_field_array(proto_fivem, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
}

extern "C" void proto_reg_handoff_fivem(void)
{
    fivem_handle = create_dissector_handle(dissect_fivem, proto_fivem);
    dissector_add_uint("udp.port", 30120, fivem_handle);
    dissector_add_uint("udp.port", 30126, fivem_handle);
    dissector_add_uint("udp.port", 30095, fivem_handle);
}

/* ---------------------------------------------------------------------------
 * Standalone plugin entry‑point (not used for in‑tree builds where plugin.c
 * is auto‑generated).
 * ----------------------------------------------------------------------- */
#ifndef FIVEM_PLUGIN_IN_TREE
extern "C" {

WS_DLL_PUBLIC const gchar plugin_version[] = "1.0.0";
WS_DLL_PUBLIC const int plugin_want_major = VERSION_MAJOR;
WS_DLL_PUBLIC const int plugin_want_minor = VERSION_MINOR;

WS_DLL_PUBLIC void plugin_register(void)
{
    static proto_plugin plug;
    plug.register_protoinfo = proto_register_fivem;
    plug.register_handoff   = proto_reg_handoff_fivem;
    proto_register_plugin(&plug);
}

} /* extern "C" */
#endif
