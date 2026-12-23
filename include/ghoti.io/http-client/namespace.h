/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Client.
 *
 * Ghoti.io HTTP Client is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP Client is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file namespace.h
 *
 * Maps every public name of this library into its version namespace.
 *
 * Kept in one file rather than beside each declaration: a type rename has to
 * be in effect before any struct tag that uses the name, and an internal
 * header may define such a tag without including the public header that
 * declares the typedef.
 *
 * `make check-symbols` fails if an exported symbol is missing from this list.
 */

#ifndef GHOTI_IO_GHCLI_NAMESPACE_H
#define GHOTI_IO_GHCLI_NAMESPACE_H

#include <ghoti.io/http-client/libver.h>

/// @cond HIDDEN_SYMBOLS

/* Public types. GCU_* names are cutil's, and cutil has already renamed them. */
#define GHCLI_Allocator GHOTIIO_HTTP_CLIENT(GHCLI_Allocator)
#define GHCLI_AllowFn GHOTIIO_HTTP_CLIENT(GHCLI_AllowFn)
#define GHCLI_Cause GHOTIIO_HTTP_CLIENT(GHCLI_Cause)
#define GHCLI_ChooseIdentityFn GHOTIIO_HTTP_CLIENT(GHCLI_ChooseIdentityFn)
#define GHCLI_Client GHOTIIO_HTTP_CLIENT(GHCLI_Client)
#define GHCLI_ClientConfig GHOTIIO_HTTP_CLIENT(GHCLI_ClientConfig)
#define GHCLI_ContentKind GHOTIIO_HTTP_CLIENT(GHCLI_ContentKind)
#define GHCLI_End GHOTIIO_HTTP_CLIENT(GHCLI_End)
#define GHCLI_Fetched GHOTIIO_HTTP_CLIENT(GHCLI_Fetched)
#define GHCLI_FetchedFn GHOTIIO_HTTP_CLIENT(GHCLI_FetchedFn)
#define GHCLI_FiberRequest GHOTIIO_HTTP_CLIENT(GHCLI_FiberRequest)
#define GHCLI_Field GHOTIIO_HTTP_CLIENT(GHCLI_Field)
#define GHCLI_Head GHOTIIO_HTTP_CLIENT(GHCLI_Head)
#define GHCLI_HostKind GHOTIIO_HTTP_CLIENT(GHCLI_HostKind)
#define GHCLI_Limits GHOTIIO_HTTP_CLIENT(GHCLI_Limits)
#define GHCLI_Phase GHOTIIO_HTTP_CLIENT(GHCLI_Phase)
#define GHCLI_Processed GHOTIIO_HTTP_CLIENT(GHCLI_Processed)
#define GHCLI_ReferenceMode GHOTIIO_HTTP_CLIENT(GHCLI_ReferenceMode)
#define GHCLI_Request GHOTIIO_HTTP_CLIENT(GHCLI_Request)
#define GHCLI_RequestHandler GHOTIIO_HTTP_CLIENT(GHCLI_RequestHandler)
#define GHCLI_RequestOptions GHOTIIO_HTTP_CLIENT(GHCLI_RequestOptions)
#define GHCLI_Result GHOTIIO_HTTP_CLIENT(GHCLI_Result)
#define GHCLI_RetryPolicy GHOTIIO_HTTP_CLIENT(GHCLI_RetryPolicy)
#define GHCLI_Scheme GHOTIIO_HTTP_CLIENT(GHCLI_Scheme)
#define GHCLI_Timeouts GHOTIIO_HTTP_CLIENT(GHCLI_Timeouts)
#define GHCLI_TlsIdentity GHOTIIO_HTTP_CLIENT(GHCLI_TlsIdentity)
#define GHCLI_TlsReport GHOTIIO_HTTP_CLIENT(GHCLI_TlsReport)
#define GHCLI_TlsSettings GHOTIIO_HTTP_CLIENT(GHCLI_TlsSettings)
#define GHCLI_TlsTrust GHOTIIO_HTTP_CLIENT(GHCLI_TlsTrust)
#define GHCLI_Url GHOTIIO_HTTP_CLIENT(GHCLI_Url)
#define GHCLI_UrlPart GHOTIIO_HTTP_CLIENT(GHCLI_UrlPart)

/* Public functions. */
#define ghcli_allocator_default GHOTIIO_HTTP_CLIENT(ghcli_allocator_default)
#define ghcli_cause_string GHOTIIO_HTTP_CLIENT(ghcli_cause_string)
#define ghcli_client_config_default GHOTIIO_HTTP_CLIENT(ghcli_client_config_default)
#define ghcli_client_create GHOTIIO_HTTP_CLIENT(ghcli_client_create)
#define ghcli_client_destroy GHOTIIO_HTTP_CLIENT(ghcli_client_destroy)
#define ghcli_fetch GHOTIIO_HTTP_CLIENT(ghcli_fetch)
#define ghcli_fiber_request_destroy GHOTIIO_HTTP_CLIENT(ghcli_fiber_request_destroy)
#define ghcli_fiber_request_finish GHOTIIO_HTTP_CLIENT(ghcli_fiber_request_finish)
#define ghcli_fiber_request_head GHOTIIO_HTTP_CLIENT(ghcli_fiber_request_head)
#define ghcli_fiber_request_read GHOTIIO_HTTP_CLIENT(ghcli_fiber_request_read)
#define ghcli_fiber_request_send GHOTIIO_HTTP_CLIENT(ghcli_fiber_request_send)
#define ghcli_fiber_request_start GHOTIIO_HTTP_CLIENT(ghcli_fiber_request_start)
#define ghcli_limits_default GHOTIIO_HTTP_CLIENT(ghcli_limits_default)
#define ghcli_limits_validate GHOTIIO_HTTP_CLIENT(ghcli_limits_validate)
#define ghcli_phase_string GHOTIIO_HTTP_CLIENT(ghcli_phase_string)
#define ghcli_request_cancel GHOTIIO_HTTP_CLIENT(ghcli_request_cancel)
#define ghcli_request_consume GHOTIIO_HTTP_CLIENT(ghcli_request_consume)
#define ghcli_request_create GHOTIIO_HTTP_CLIENT(ghcli_request_create)
#define ghcli_request_release GHOTIIO_HTTP_CLIENT(ghcli_request_release)
#define ghcli_request_send GHOTIIO_HTTP_CLIENT(ghcli_request_send)
#define ghcli_request_send_trailers GHOTIIO_HTTP_CLIENT(ghcli_request_send_trailers)
#define ghcli_request_start GHOTIIO_HTTP_CLIENT(ghcli_request_start)
#define ghcli_result_string GHOTIIO_HTTP_CLIENT(ghcli_result_string)
#define ghcli_redirect_policy_default GHOTIIO_HTTP_CLIENT(ghcli_redirect_policy_default)
#define ghcli_redirect_policy_validate GHOTIIO_HTTP_CLIENT(ghcli_redirect_policy_validate)
#define ghcli_redirect_stop_string GHOTIIO_HTTP_CLIENT(ghcli_redirect_stop_string)
#define ghcli_request_url GHOTIIO_HTTP_CLIENT(ghcli_request_url)
#define ghcli_codings_of GHOTIIO_HTTP_CLIENT(ghcli_codings_of)
#define ghcli_codings_create GHOTIIO_HTTP_CLIENT(ghcli_codings_create)
#define ghcli_decoder_create GHOTIIO_HTTP_CLIENT(ghcli_decoder_create)
#define ghcli_decoder_destroy GHOTIIO_HTTP_CLIENT(ghcli_decoder_destroy)
#define ghcli_decoder_give GHOTIIO_HTTP_CLIENT(ghcli_decoder_give)
#define ghcli_decoder_keep GHOTIIO_HTTP_CLIENT(ghcli_decoder_keep)
#define ghcli_decoder_end GHOTIIO_HTTP_CLIENT(ghcli_decoder_end)
#define ghcli_decoder_take GHOTIIO_HTTP_CLIENT(ghcli_decoder_take)
#define ghcli_decoder_used GHOTIIO_HTTP_CLIENT(ghcli_decoder_used)
#define ghcli_auth_answer_clear GHOTIIO_HTTP_CLIENT(ghcli_auth_answer_clear)
#define ghcli_auth_hex GHOTIIO_HTTP_CLIENT(ghcli_auth_hex)
#define ghcli_auth_info_read GHOTIIO_HTTP_CLIENT(ghcli_auth_info_read)
#define ghcli_auth_is GHOTIIO_HTTP_CLIENT(ghcli_auth_is)
#define ghcli_auth_scheme_string GHOTIIO_HTTP_CLIENT(ghcli_auth_scheme_string)
#define ghcli_challenge_param GHOTIIO_HTTP_CLIENT(ghcli_challenge_param)
#define ghcli_challenges_free GHOTIIO_HTTP_CLIENT(ghcli_challenges_free)
#define ghcli_challenges_read GHOTIIO_HTTP_CLIENT(ghcli_challenges_read)
#define ghcli_challenges_tell GHOTIIO_HTTP_CLIENT(ghcli_challenges_tell)
#define ghcli_credentials_add GHOTIIO_HTTP_CLIENT(ghcli_credentials_add)
#define ghcli_credentials_answer GHOTIIO_HTTP_CLIENT(ghcli_credentials_answer)
#define ghcli_credentials_choose GHOTIIO_HTTP_CLIENT(ghcli_credentials_choose)
#define ghcli_credentials_create GHOTIIO_HTTP_CLIENT(ghcli_credentials_create)
#define ghcli_credentials_learn GHOTIIO_HTTP_CLIENT(ghcli_credentials_learn)
#define ghcli_credentials_ref GHOTIIO_HTTP_CLIENT(ghcli_credentials_ref)
#define ghcli_credentials_refuse GHOTIIO_HTTP_CLIENT(ghcli_credentials_refuse)
#define ghcli_credentials_release GHOTIIO_HTTP_CLIENT(ghcli_credentials_release)
#define ghcli_credentials_remove GHOTIIO_HTTP_CLIENT(ghcli_credentials_remove)
#define ghcli_credentials_would GHOTIIO_HTTP_CLIENT(ghcli_credentials_would)
#define ghcli_digest_compute GHOTIIO_HTTP_CLIENT(ghcli_digest_compute)
#define ghcli_digest_terms GHOTIIO_HTTP_CLIENT(ghcli_digest_terms)
#define ghcli_digest_userhash GHOTIIO_HTTP_CLIENT(ghcli_digest_userhash)
#define ghcli_link_decline GHOTIIO_HTTP_CLIENT(ghcli_link_decline)
#define ghcli_link_is_localhost GHOTIIO_HTTP_CLIENT(ghcli_link_is_localhost)
#define ghcli_redirect_decide GHOTIIO_HTTP_CLIENT(ghcli_redirect_decide)
#define ghcli_redirect_keep_fields GHOTIIO_HTTP_CLIENT(ghcli_redirect_keep_fields)
#define ghcli_redirect_with_fragment GHOTIIO_HTTP_CLIENT(ghcli_redirect_with_fragment)
#define ghcli_retry_policy_default GHOTIIO_HTTP_CLIENT(ghcli_retry_policy_default)
#define ghcli_retry_policy_validate GHOTIIO_HTTP_CLIENT(ghcli_retry_policy_validate)
#define ghcli_timeouts_default GHOTIIO_HTTP_CLIENT(ghcli_timeouts_default)
#define ghcli_timeouts_validate GHOTIIO_HTTP_CLIENT(ghcli_timeouts_validate)
#define ghcli_tls_nist_preset GHOTIIO_HTTP_CLIENT(ghcli_tls_nist_preset)
#define ghcli_tls_settings_default GHOTIIO_HTTP_CLIENT(ghcli_tls_settings_default)
#define ghcli_url_free GHOTIIO_HTTP_CLIENT(ghcli_url_free)
#define ghcli_url_origin_equal GHOTIIO_HTTP_CLIENT(ghcli_url_origin_equal)
#define ghcli_url_parse GHOTIIO_HTTP_CLIENT(ghcli_url_parse)
#define ghcli_url_resolve GHOTIIO_HTTP_CLIENT(ghcli_url_resolve)
#define ghcli_url_write GHOTIIO_HTTP_CLIENT(ghcli_url_write)
#define ghcli_url_write_host GHOTIIO_HTTP_CLIENT(ghcli_url_write_host)
#define ghcli_version_number GHOTIIO_HTTP_CLIENT(ghcli_version_number)
#define ghcli_version_string GHOTIIO_HTTP_CLIENT(ghcli_version_string)

/* Internal functions, which a static library shows. */
#define ghcli_budget_request GHOTIIO_HTTP_CLIENT(ghcli_budget_request)
#define ghcli_budget_retry GHOTIIO_HTTP_CLIENT(ghcli_budget_retry)
#define ghcli_engine_begin GHOTIIO_HTTP_CLIENT(ghcli_engine_begin)
#define ghcli_engine_cancel GHOTIIO_HTTP_CLIENT(ghcli_engine_cancel)
#define ghcli_engine_closing GHOTIIO_HTTP_CLIENT(ghcli_engine_closing)
#define ghcli_engine_consume GHOTIIO_HTTP_CLIENT(ghcli_engine_consume)
#define ghcli_engine_create GHOTIIO_HTTP_CLIENT(ghcli_engine_create)
#define ghcli_engine_destroy GHOTIIO_HTTP_CLIENT(ghcli_engine_destroy)
#define ghcli_engine_drain GHOTIIO_HTTP_CLIENT(ghcli_engine_drain)
#define ghcli_engine_eof GHOTIIO_HTTP_CLIENT(ghcli_engine_eof)
#define ghcli_engine_fail GHOTIIO_HTTP_CLIENT(ghcli_engine_fail)
#define ghcli_engine_feed GHOTIIO_HTTP_CLIENT(ghcli_engine_feed)
#define ghcli_engine_h1_ops GHOTIIO_HTTP_CLIENT(ghcli_engine_h1_ops)
#define ghcli_engine_next_deadline GHOTIIO_HTTP_CLIENT(ghcli_engine_next_deadline)
#define ghcli_engine_output GHOTIIO_HTTP_CLIENT(ghcli_engine_output)
#define ghcli_engine_output_consume GHOTIIO_HTTP_CLIENT(ghcli_engine_output_consume)
#define ghcli_engine_report_content GHOTIIO_HTTP_CLIENT(ghcli_engine_report_content)
#define ghcli_engine_report_end GHOTIIO_HTTP_CLIENT(ghcli_engine_report_end)
#define ghcli_engine_report_head GHOTIIO_HTTP_CLIENT(ghcli_engine_report_head)
#define ghcli_engine_report_interim GHOTIIO_HTTP_CLIENT(ghcli_engine_report_interim)
#define ghcli_engine_report_room GHOTIIO_HTTP_CLIENT(ghcli_engine_report_room)
#define ghcli_engine_report_trailers GHOTIIO_HTTP_CLIENT(ghcli_engine_report_trailers)
#define ghcli_engine_request_is_good GHOTIIO_HTTP_CLIENT(ghcli_engine_request_is_good)
#define ghcli_engine_reusable GHOTIIO_HTTP_CLIENT(ghcli_engine_reusable)
#define ghcli_engine_room GHOTIIO_HTTP_CLIENT(ghcli_engine_room)
#define ghcli_engine_send GHOTIIO_HTTP_CLIENT(ghcli_engine_send)
#define ghcli_engine_send_trailers GHOTIIO_HTTP_CLIENT(ghcli_engine_send_trailers)
#define ghcli_engine_stop_sending GHOTIIO_HTTP_CLIENT(ghcli_engine_stop_sending)
#define ghcli_engine_tick GHOTIIO_HTTP_CLIENT(ghcli_engine_tick)
#define ghcli_engine_wants_read GHOTIIO_HTTP_CLIENT(ghcli_engine_wants_read)
#define ghcli_fields_copy GHOTIIO_HTTP_CLIENT(ghcli_fields_copy)
#define ghcli_keep_alive_timeout GHOTIIO_HTTP_CLIENT(ghcli_keep_alive_timeout)
#define ghcli_lane_acquire GHOTIIO_HTTP_CLIENT(ghcli_lane_acquire)
#define ghcli_lanes_drain GHOTIIO_HTTP_CLIENT(ghcli_lanes_drain)
#define ghcli_link_begin GHOTIIO_HTTP_CLIENT(ghcli_link_begin)
#define ghcli_link_close GHOTIIO_HTTP_CLIENT(ghcli_link_close)
#define ghcli_link_done GHOTIIO_HTTP_CLIENT(ghcli_link_done)
#define ghcli_link_enter GHOTIIO_HTTP_CLIENT(ghcli_link_enter)
#define ghcli_link_heard GHOTIIO_HTTP_CLIENT(ghcli_link_heard)
#define ghcli_link_leave GHOTIIO_HTTP_CLIENT(ghcli_link_leave)
#define ghcli_link_open GHOTIIO_HTTP_CLIENT(ghcli_link_open)
#define ghcli_link_settle GHOTIIO_HTTP_CLIENT(ghcli_link_settle)
#define ghcli_link_steps GHOTIIO_HTTP_CLIENT(ghcli_link_steps)
#define ghcli_link_tls GHOTIIO_HTTP_CLIENT(ghcli_link_tls)
#define ghcli_link_unref GHOTIIO_HTTP_CLIENT(ghcli_link_unref)
#define ghcli_method_is_idempotent GHOTIIO_HTTP_CLIENT(ghcli_method_is_idempotent)
#define ghcli_now_ms GHOTIIO_HTTP_CLIENT(ghcli_now_ms)
#define ghcli_request_allocator GHOTIIO_HTTP_CLIENT(ghcli_request_allocator)
#define ghcli_request_attach GHOTIIO_HTTP_CLIENT(ghcli_request_attach)
#define ghcli_request_fail GHOTIIO_HTTP_CLIENT(ghcli_request_fail)
#define ghcli_sessions_count GHOTIIO_HTTP_CLIENT(ghcli_sessions_count)
#define ghcli_sessions_create GHOTIIO_HTTP_CLIENT(ghcli_sessions_create)
#define ghcli_sessions_destroy GHOTIIO_HTTP_CLIENT(ghcli_sessions_destroy)
#define ghcli_sessions_forget GHOTIIO_HTTP_CLIENT(ghcli_sessions_forget)
#define ghcli_sessions_put GHOTIIO_HTTP_CLIENT(ghcli_sessions_put)
#define ghcli_sessions_take GHOTIIO_HTTP_CLIENT(ghcli_sessions_take)
#define ghcli_tls_cause GHOTIIO_HTTP_CLIENT(ghcli_tls_cause)
#define ghcli_tls_choose GHOTIIO_HTTP_CLIENT(ghcli_tls_choose)
#define ghcli_tls_create GHOTIIO_HTTP_CLIENT(ghcli_tls_create)
#define ghcli_tls_destroy GHOTIIO_HTTP_CLIENT(ghcli_tls_destroy)
#define ghcli_tls_endpoint GHOTIIO_HTTP_CLIENT(ghcli_tls_endpoint)
#define ghcli_tls_report GHOTIIO_HTTP_CLIENT(ghcli_tls_report)
#define ghcli_tls_sessions GHOTIIO_HTTP_CLIENT(ghcli_tls_sessions)

/// @endcond

#endif // GHOTI_IO_GHCLI_NAMESPACE_H
