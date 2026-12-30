<?php

declare(strict_types=1);

namespace LoGuard\Sdk\Tests\Unit;

use LoGuard\Sdk\Http\CapturePolicy;
use LoGuard\Sdk\Http\HttpEventFactory;
use LoGuard\Sdk\Http\RequestContext;
use LoGuard\Sdk\Http\SessionContext;
use PHPUnit\Framework\TestCase;

final class SessionContextTest extends TestCase
{
    public function testMatchesPythonSdkByteForByte(): void
    {
        $k = SessionContext::key('lg_live_test_key');
        self::assertSame(
            ['ctx' => 's=f9814f3acb2c30785818a29c7501e85c; a=9a08d1e7d7d8743576d7f20b39d0b325'],
            SessionContext::meta('raw-session-cookie-value', '42', $k)
        );
    }

    public function testNoKeyOrValueMeansNoContext(): void
    {
        self::assertSame([], SessionContext::meta('sid', '1', null));
        self::assertSame([], SessionContext::meta(null, null, SessionContext::key('k')));
    }

    public function testCookieFallback(): void
    {
        self::assertSame('abc', SessionContext::nativeSessionId(['ci_session' => 'abc']));
        self::assertNull(SessionContext::nativeSessionId(['other' => 'x']));
    }

    public function testFactoryAddsOnlyHashes(): void
    {
        $event = (new HttpEventFactory())->create(
            new RequestContext('GET', '/account', 200, '203.0.113.5', null, null, '7', [], [], null, null, 'RAWSESSIONID123'),
            new CapturePolicy(trackAll: true),
            SessionContext::key('k1')
        );
        self::assertNotNull($event);
        self::assertMatchesRegularExpression('/^s=[0-9a-f]{32}; a=[0-9a-f]{32}$/', $event['meta']['ctx']);
        self::assertStringNotContainsString('RAWSESSIONID123', json_encode($event));
    }

    public function testFactoryWithoutKeyIsUnchanged(): void
    {
        $event = (new HttpEventFactory())->create(
            new RequestContext('GET', '/x', 200, '203.0.113.5', null, null, null, [], [], null, null, 'sid'),
            new CapturePolicy(trackAll: true)
        );
        self::assertArrayNotHasKey('ctx', $event['meta']);
    }
}
