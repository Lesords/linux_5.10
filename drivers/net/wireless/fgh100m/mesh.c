/*
 * Copyright 2023 Morse Micro
 */
#include <linux/timer.h>
#include <linux/bitfield.h>

#include "morse.h"
#include "mac.h"
#include "mesh.h"

/**
 * Periodic Time to trigger probe req in Mesh mode for discovery of new neigbor peers
 */
#define MESH_DISCOVERY_PROBE_PERIOD_S (60)
/**
 * Initial delay to trigger probe req in Mesh mode for discovery of new neigbor peers
 */
#define MESH_INITIAL_DISCOVERY_PROBE_DELAY_S (5)

static void morse_schedule_mesh_probe_timer(struct morse_mesh *mesh, int delay)
{
	unsigned long timeout;

	timeout = jiffies + msecs_to_jiffies(delay * 1000);

	mod_timer(&mesh->mesh_probe_timer, timeout);
}

int morse_cmd_process_mbca_conf(struct morse_vif *mors_if, struct morse_cmd_mbca *mbca)
{
	struct morse_mesh *mesh;

	if (!mors_if || !mors_if->mesh)
		return -EFAULT;

	mesh = mors_if->mesh;
	mesh->mbca.config = mbca->mbca_config;
	mesh->mbca.beacon_timing_report_interval = mbca->beacon_timing_report_interval;
	mesh->mbca.min_beacon_gap_ms = mbca->min_beacon_gap_ms;
	mesh->mbca.tbtt_adj_interval_ms = mbca->tbtt_adj_interval_ms;
	mesh->mbca.mbss_start_scan_duration_ms = mbca->mbss_start_scan_duration_ms;

	return 0;
}

int morse_cmd_cfg_mesh_bss(struct morse_vif *mors_if, bool stop_mesh)
{
	struct morse_mesh *mesh = mors_if->mesh;
	struct morse *mors = morse_vif_to_morse(mors_if);
	int ret;

	/* Reset MBCA configuration parameter if beaconing is not enabled */
	if (mesh->mesh_beaconless_mode)
		mesh->mbca.config = 0;

	ret = morse_cmd_cfg_mesh(mors, mors_if, stop_mesh, !mesh->mesh_beaconless_mode);
	if (!ret)
		morse_info(mors, "%s: beaconless:%u stop:%u mbca.config:0x%02x\n",
				__func__, mesh->mesh_beaconless_mode, stop_mesh, mesh->mbca.config);

	mesh->mbca.beacon_count = 0;

	return ret;
}

int morse_cmd_set_mesh_config(struct morse_vif *mors_if,
			struct morse_cmd_mesh_config *mesh_config)
{
	struct ieee80211_vif *vif;
	struct morse *mors;
	struct morse_mesh *mesh;

	if (!mors_if)
		return -EFAULT;

	vif = morse_vif_to_ieee80211_vif(mors_if);
	mors = morse_vif_to_morse(mors_if);
	mesh = mors_if->mesh;

	if (!ieee80211_vif_is_mesh(vif) || mesh->is_mesh_active)
		return -ENOENT;
	if (mesh_config->mesh_id_len > IEEE80211_MAX_SSID_LEN)
		return -EINVAL;

	memcpy(mesh->mesh_id, mesh_config->mesh_id, mesh_config->mesh_id_len);
	mesh->mesh_id_len = mesh_config->mesh_id_len;
	mesh->mesh_beaconless_mode = mesh_config->mesh_beaconless_mode;
	mesh->max_plinks = mesh_config->max_plinks;

	if (morse_cmd_cfg_mesh_bss(mors_if, false))
		return -EPERM;

	if (mesh->mesh_beaconless_mode)
		morse_schedule_mesh_probe_timer(mesh, 0);
	mesh->is_mesh_active = true;

	return 0;
}

#if KERNEL_VERSION(4, 14, 0) > LINUX_VERSION_CODE
static void morse_mesh_probe_timer_cb(unsigned long addr)
#else
static void morse_mesh_probe_timer_cb(struct timer_list *t)
#endif
{
#if KERNEL_VERSION(4, 14, 0) > LINUX_VERSION_CODE
	struct morse_mesh *mesh = (struct morse_mesh *)addr;
#else
	struct morse_mesh *mesh = from_timer(mesh, t, mesh_probe_timer);
#endif
	struct morse_vif *mors_if = mesh->mors_if;
	struct ieee80211_vif *vif;
	struct morse *mors;
	u8 bcast_addr[ETH_ALEN];
	u32 next_probe_delay;

	if (!mors_if) {
		pr_info("Mesh probe timer: ERROR! mors_if NULL\n");
		MORSE_WARN_ON(1);
		return;
	}
	vif = morse_vif_to_ieee80211_vif(mors_if);
	mors = morse_vif_to_morse(mors_if);

	if (!ieee80211_vif_is_mesh(vif))
		return;

	eth_broadcast_addr(bcast_addr);
	morse_mac_tx_mesh_probe_req(mors_if, bcast_addr);

	if (mors_if->ap->num_stas)
		next_probe_delay = MESH_DISCOVERY_PROBE_PERIOD_S;
	else
		next_probe_delay = MESH_INITIAL_DISCOVERY_PROBE_DELAY_S;

	morse_schedule_mesh_probe_timer(mesh, next_probe_delay);
}

int morse_mac_tx_mesh_probe_req(struct morse_vif *mors_if, const u8 *dest_addr)
{
	struct ieee80211_vif *vif;
	struct morse_mesh *mesh;
	struct morse *mors;
	struct sk_buff *skb = NULL;
	struct ieee80211_hdr *hdr;

	if (!mors_if)
		return -EFAULT;

	vif = morse_vif_to_ieee80211_vif(mors_if);
	mors = morse_vif_to_morse(mors_if);
	mesh = mors_if->mesh;

	if (!ieee80211_vif_is_mesh(vif) || !mesh || !mesh->mesh_id_len) {
		morse_err(mors, "Failed to send mesh probe req\n");
		return -ENOENT;
	}

	skb = ieee80211_probereq_get(mors->hw, vif->addr, mesh->mesh_id,
				mesh->mesh_id_len, 0);
	if (!skb) {
		morse_err(mors, "Failed to allocate mesh probe req\n");
		return -ENOMEM;
	}
	hdr = (struct ieee80211_hdr *) skb->data;
	memcpy(hdr->addr1, dest_addr, ETH_ALEN);

	if (morse_mac_tx_mgmt_frame(vif, skb)) {
		morse_err(mors, "Failed to send mesh probe req\n");
		dev_kfree_skb_any(skb);
		return -EPERM;
	}

	return 0;
}

int morse_mac_process_rx_mesh_probe_req(struct morse_vif *mors_if,
		struct dot11ah_ies_mask *ies_mask, struct ieee80211_rx_status *rx_status,
		const u8 *src_addr)
{
	struct ieee80211_vif *vif;
	struct ie_element *mesh_id_ie = &ies_mask->ies[WLAN_EID_MESH_ID];
	struct morse_mesh *mesh;
	struct morse *mors;
	struct ieee80211_sta *sta;

	if (!mors_if)
		return -EFAULT;

	vif = morse_vif_to_ieee80211_vif(mors_if);
	mors = morse_vif_to_morse(mors_if);
	mesh = mors_if->mesh;

	if (!ieee80211_vif_is_mesh(vif))
		return -ENOENT;

	rcu_read_lock();
	sta = ieee80211_find_sta_by_ifaddr(mors->hw, src_addr, vif->addr);
	if (sta) {
		rcu_read_unlock();
		return -EACCES;
	}
	rcu_read_unlock();

	if (morse_dot11ah_is_mesh_peer_known(src_addr))
		return 0;

	if (mesh_id_ie->len != 0 && (mesh_id_ie->len == mesh->mesh_id_len &&
			!memcmp(mesh_id_ie->ptr, mesh->mesh_id, mesh->mesh_id_len))) {
		memcpy(&mesh->probe_rx_status, rx_status, sizeof(mesh->probe_rx_status));
	}

	return 0;
}

int morse_mac_add_meshid_ie(struct morse_vif *mors_if, struct sk_buff *skb,
			struct dot11ah_ies_mask *ies_mask)
{
	u8 mesh_id[IEEE80211_MAX_SSID_LEN];
	struct ie_element *ssid_ie = &ies_mask->ies[WLAN_EID_SSID];
	struct ie_element *mesh_id_ie = &ies_mask->ies[WLAN_EID_MESH_ID];
	struct ieee80211_vif *vif;
	struct morse_mesh *mesh;

	if (!mors_if || !ies_mask)
		return -EFAULT;

	vif = morse_vif_to_ieee80211_vif(mors_if);
	mesh = mors_if->mesh;

	if (!mesh || !mesh->mesh_id_len)
		return -1;

	memcpy(mesh_id, mesh->mesh_id, mesh->mesh_id_len);

	mesh_id_ie->ptr = NULL;

	morse_dot11ah_insert_element(ies_mask, WLAN_EID_MESH_ID,
			(u8 *)mesh_id, mesh->mesh_id_len);

	ssid_ie->len = 0;

	return 0;
}

int morse_mac_process_mesh_tx_mgmt(struct morse_vif *mors_if,
	struct sk_buff *skb, struct dot11ah_ies_mask *ies_mask)
{
	struct ieee80211_vif *vif;
	struct ie_element *mesh_id_ie;
	struct ieee80211_hdr *hdr;
	struct morse_mesh *mesh;
	struct morse *mors;
	struct sk_buff *skb_probe_resp;
	struct ieee80211_rx_status *rx_status;

	if (!mors_if || !skb || !ies_mask)
		return -EFAULT;

	hdr = (struct ieee80211_hdr *)skb->data;
	mesh_id_ie = &ies_mask->ies[WLAN_EID_MESH_ID];
	vif = morse_vif_to_ieee80211_vif(mors_if);
	mors = morse_vif_to_morse(mors_if);
	mesh = mors_if->mesh;

	if (!ieee80211_vif_is_mesh(vif))
		return -ENOENT;

	if (ieee80211_is_probe_resp(hdr->frame_control)) {
		/* Probe resp processing */
		if (mesh->mesh_beaconless_mode) {
			struct ieee80211_mgmt *mgt_probe_resp;

			rx_status = &mesh->probe_rx_status;
			skb_probe_resp = skb_copy(skb, GFP_ATOMIC);

			if (skb_probe_resp == NULL) {
				morse_err(mors, "%s: SKB for probe resp failed\n", __func__);
				return -ENOMEM;
			}
			mgt_probe_resp = (struct ieee80211_mgmt *)skb_probe_resp->data;
			memcpy(IEEE80211_SKB_RXCB(skb_probe_resp), rx_status, sizeof(*rx_status));
			memcpy(mgt_probe_resp->sa, mgt_probe_resp->da, ETH_ALEN);
			memcpy(mgt_probe_resp->bssid, mgt_probe_resp->da, ETH_ALEN);
			memcpy(mgt_probe_resp->da, vif->addr, ETH_ALEN);

			if (skb_probe_resp->len > 0) {
				morse_dbg(mors, "%s: Indicating SKB for probe resp\n", __func__);
				ieee80211_rx_irqsafe(mors->hw, skb_probe_resp);
			}
			/* Add this mesh peer into cssid list */
			morse_dot11ah_add_mesh_peer(ies_mask, mgt_probe_resp->u.probe_resp.capab_info,
				hdr->addr1);

		} else if (mesh->mbca.config != 0) {
			/* Enable MBCA Capability */
			if (ies_mask->ies[WLAN_EID_MESH_CONFIG].ptr)
				morse_enable_mbca_capability(ies_mask->ies[WLAN_EID_MESH_CONFIG].ptr);
		}

	} else if (ieee80211_is_probe_req(hdr->frame_control)) {
		/* Probe req processing: Add Mesh ID in probe req
		 * in beacon less mode
		 */
		if (mesh->mesh_beaconless_mode)
			morse_mac_add_meshid_ie(mors_if, skb, ies_mask);
	}

	return 0;
}

int morse_mesh_deinit(struct morse_vif *mors_if)
{
	struct morse_mesh *mesh = mors_if->mesh;

	del_timer_sync(&mesh->mesh_probe_timer);
	kfree(mors_if->mesh);

	return 0;
}

int morse_mesh_init(struct morse_vif *mors_if)
{
	struct morse_mesh *mesh;

	mors_if->mesh = kzalloc(sizeof(*mors_if->mesh), GFP_KERNEL);
	if (!mors_if->mesh)
		return -ENOMEM;

	mesh = mors_if->mesh;
	mesh->mors_if = mors_if;
	mesh->mesh_id_len = 0;
#if KERNEL_VERSION(4, 14, 0) > LINUX_VERSION_CODE
	init_timer(&mesh->mesh_probe_timer);
	mesh->mesh_probe_timer.data = (unsigned long)mesh;
	mesh->mesh_probe_timer.function = morse_mesh_probe_timer_cb;
	add_timer(&mesh->mesh_probe_timer);
#else
	timer_setup(&mesh->mesh_probe_timer, morse_mesh_probe_timer_cb, 0);
#endif

	/* Assign default values for Mesh Beacon Collision Avoidance configuration
	 * parameters. It will be overwritten by supplicant configuration before interface
	 * start.
	 */
	mesh->mbca.config = MESH_MBCA_CFG_TBTT_SEL_ENABLE;
	mesh->mbca.beacon_timing_report_interval = DEFAULT_MESH_BCN_TIMING_REPORT_INT;
	mesh->mbca.mbss_start_scan_duration_ms = DEFAULT_MBSS_START_SCAN_DURATION_MS;
	mesh->mbca.min_beacon_gap_ms = DEFAULT_MBCA_MIN_BEACON_GAP_MS;
	mesh->mbca.tbtt_adj_interval_ms = DEFAULT_TBTT_ADJ_INTERVAL_MSEC;

	return 0;
}
