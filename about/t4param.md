# Summary of `src/t4param.rs`

## Purpose

Connection parameters and random configuration for Wis connections.

## Structs

- **`WsConnectParam`** — Holds all configurable parameters for a Wis connection: packet scheme, MTU, TTL, maximum file length, queue sizes, latency, random packet length settings, and intermediate packet queue configuration.
- **`RandomConfig`** — Configuration for random packet length generation, including min/max payload sizes and probability of fake packets.

## Key Methods

- **`WsConnectParam::new()`** — Create connection parameters from a packet scheme and MTU.
- **`WsConnectParam::sheme()` / `mtu()` / `ttl_max_start_cost()` / `max_len_file()` / `maximum_length_fback_queue_packages()` / `maximum_length_udp_queue_packages()` / `maximum_length_queue_unconfirmed_packages()` / `start_ms_latency()` / `intermediate_questionable_packages_queue()` / `need_init_random()` / `instant_feedback_on_packet_loss()` / `max_num_attempts_resend_package()`** — Accessor methods for all connection parameters.
- **`RandomConfig::new()`** — Create random config with specified min/max payload lengths and fake packet probability.
