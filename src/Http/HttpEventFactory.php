<?php

declare(strict_types=1);

namespace LoGuard\Sdk\Http;

final class HttpEventFactory
{
    /**
     * @param string|null $contextKey SessionContext::key(apiKey); when given, meta['ctx'] carries the hashed
     *                                session / account (never the raw values)
     * @return array<string, mixed>|null
     */
    public function create(RequestContext $context, CapturePolicy $policy, ?string $contextKey = null): ?array
    {
        if (!$policy->tracks($context->statusCode)) {
            return null;
        }

        $meta = ['method' => strtoupper($context->method)];
        $wantedHeaders = HeaderPolicy::sanitizeRequested($policy->headers);
        $headers = HeaderPolicy::collect($wantedHeaders, function (string $name) use ($context): ?string {
            foreach ($context->headers as $header => $value) {
                if (strcasecmp($header, $name) === 0) {
                    return is_array($value) ? implode(', ', $value) : $value;
                }
            }
            return null;
        });
        if ($headers !== []) {
            $meta['headers'] = $headers;
        }

        if ($policy->securityCapture) {
            $query = FieldPolicy::captureSecurityQuery($context->query);

            if ($query !== []) {
                $meta['query'] = $query;
            }
        } elseif ($context->routeName !== null) {
            $query = FieldPolicy::captureQuery(
                $policy->queryByRoute[$context->routeName] ?? [],
                $context->query
            );

            if ($query !== []) {
                $meta['query'] = $query;
            }
        }

        if ($policy->securityCapture) {
            $body = FieldPolicy::captureSecurityBody(
                $context->rawBody,
                $context->contentType,
                $policy->maxBodyBytes,
                $policy->maxJsonDepth
            );

            $meta = [...$meta, ...$body->toMeta()];
        } elseif ($context->routeName !== null) {
            $paths = $policy->bodyByRoute[$context->routeName] ?? [];

            if ($paths !== []) {
                $body = FieldPolicy::captureBody(
                    $paths,
                    $context->rawBody,
                    $context->contentType,
                    $policy->maxBodyBytes,
                    $policy->maxJsonDepth
                );

                $meta = [...$meta, ...$body->toMeta()];
            }
        }

        if ($contextKey !== null) {
            $meta = [...$meta, ...SessionContext::meta($context->sessionId, $context->userId, $contextKey)];
        }

        return [
            'type' => 'http_request',
            'ip' => ClientIp::resolve($context->directPeerIp, $context->forwardedFor, $policy->trustedProxies),
            'path' => '/' . ltrim($context->path, '/'),
            'status_code' => $context->statusCode,
            'user_id' => $context->userId,
            'meta' => $meta,
        ];
    }
}
