#ifndef AWS_HTTP_STATISTICS_H
#define AWS_HTTP_STATISTICS_H

/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

#include <aws/http/http.h>

#include <aws/common/statistics.h>

AWS_PUSH_SANE_WARNING_LEVEL

enum aws_crt_http_statistics_category {
    AWSCRT_STAT_CAT_HTTP1_CHANNEL = AWS_CRT_STATISTICS_CATEGORY_BEGIN_RANGE(AWS_C_HTTP_PACKAGE_ID),
    AWSCRT_STAT_CAT_HTTP2_CHANNEL,
};

/**
 * Statistics an HTTP/1.1 connection reports on each sample.
 *
 * The pending times are the time, within the sample interval, that the connection had a current stream in each
 * direction. Byte counts are not tracked here: they come from the socket handler's statistics for the same interval.
 * Their ratio reflects the connection's throughput only when HTTP expected IO for the whole interval, so the
 * connection monitor checks an interval only if the same stream was current at both ends of it, in either direction,
 * and was_paused is false.
 */
struct aws_crt_statistics_http1_channel {
    aws_crt_statistics_category_t category;

    uint64_t pending_outgoing_stream_ms;
    uint64_t pending_incoming_stream_ms;

    uint32_t current_outgoing_stream_id;
    uint32_t current_incoming_stream_id;

    /* True if during the time of report, there has ever been a current stream while neither direction could move
     * bytes: waiting for chunks or manual writes, or blocked by a closed read window */
    bool was_paused;
};

/**
 * Statistics an HTTP/2 connection reports on each sample.
 *
 * The pending times are the time, within the sample interval, that the connection had DATA to send (outgoing) and
 * active streams (incoming). As with HTTP/1.1, byte counts come from the socket handler's statistics. The connection
 * monitor checks an interval only if was_inactive and was_paused are both false, so that a gap does not make a
 * healthy connection look slow.
 */
struct aws_crt_statistics_http2_channel {
    aws_crt_statistics_category_t category;

    uint64_t pending_outgoing_stream_ms;
    uint64_t pending_incoming_stream_ms;

    /* True if during the time of report, there has ever been no active streams on the connection */
    bool was_inactive;

    /* True if during the time of report, there has ever been active streams that were all paused by the application:
     * waiting for manual writes with no DATA received in this report, or with a read window left closed. A stall on
     * the peer's flow-control window is not a pause. */
    bool was_paused;
};

AWS_EXTERN_C_BEGIN

/**
 * Initializes a http channel handler statistics struct
 */
AWS_HTTP_API
int aws_crt_statistics_http1_channel_init(struct aws_crt_statistics_http1_channel *stats);

/**
 * Cleans up a http channel handler statistics struct
 */
AWS_HTTP_API
void aws_crt_statistics_http1_channel_cleanup(struct aws_crt_statistics_http1_channel *stats);

/**
 * Resets a http channel handler statistics struct's statistics
 */
AWS_HTTP_API
void aws_crt_statistics_http1_channel_reset(struct aws_crt_statistics_http1_channel *stats);

/**
 * Initializes a HTTP/2 channel handler statistics struct
 */
AWS_HTTP_API
void aws_crt_statistics_http2_channel_init(struct aws_crt_statistics_http2_channel *stats);
/**
 * Resets a HTTP/2 channel handler statistics struct's statistics
 */
AWS_HTTP_API
void aws_crt_statistics_http2_channel_reset(struct aws_crt_statistics_http2_channel *stats);

AWS_EXTERN_C_END
AWS_POP_SANE_WARNING_LEVEL

#endif /* AWS_HTTP_STATISTICS_H */
