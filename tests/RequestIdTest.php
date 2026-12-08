<?php

namespace Touchque\DeviceRisk\Tests;

use PHPUnit\Framework\TestCase;
use Touchque\DeviceRisk\Config;
use Touchque\DeviceRisk\Exceptions\TouchqueAPIException;
use Touchque\DeviceRisk\Exceptions\TouchqueNetworkException;
use Touchque\DeviceRisk\RequestId;
use Touchque\DeviceRisk\TouchqueDeviceRisk;

/** X-Request-Id out and back, and the case code of a 5xx, against the shared fake Touchque API. */
class RequestIdTest extends TestCase
{
    private static ?FakeApi $api = null;

    public static function setUpBeforeClass(): void
    {
        exec('which node', $out, $code);
        if ($code !== 0) {
            self::markTestSkipped('node is required for contract tests');
        }
        self::$api = FakeApi::start();
    }

    public static function tearDownAfterClass(): void
    {
        if (self::$api) {
            self::$api->close();
        }
    }

    protected function setUp(): void
    {
        self::$api->reset();
    }

    private function client(?callable $requestId = null): TouchqueDeviceRisk
    {
        return new TouchqueDeviceRisk(new Config('tq_test_key', 'test_secret', self::$api->baseUrl, 10000, $requestId));
    }

    /** @return array<int, ?string> */
    private function sentIds(): array
    {
        $ch = curl_init(self::$api->baseUrl . '/__test/request-ids');
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        return array_column(json_decode((string)curl_exec($ch), true) ?? [], 'requestId');
    }

    private function failedCheck(?callable $requestId = null): TouchqueAPIException
    {
        try {
            $this->client($requestId)->check('dre_aaaaaaaaaaaaaaaaaaaaaa');
        } catch (TouchqueAPIException $e) {
            return $e;
        }
        $this->fail('the check must throw');
    }

    public function testA5xxCarriesTheCaseCodeAndTheCallersOwnRequestId(): void
    {
        self::$api->opts(['serverError' => true]);
        $e = $this->failedCheck(fn () => 'mine-1');
        $this->assertSame([500, 'OR-7K2P-9QXM', 'mine-1'], [$e->getStatus(), $e->getCaseCode(), $e->getRequestId()]);
        $this->assertSame(['mine-1'], $this->sentIds());
    }

    public function testAGeneratedIdWhenNoneOrAnInvalidOneIsGiven(): void
    {
        self::$api->opts(['serverError' => true]);
        $first = $this->failedCheck();
        $second = $this->failedCheck(fn () => 'has space');
        $this->assertMatchesRegularExpression('/^rq_[a-z2-7]{16}$/', (string)$first->getRequestId());
        $this->assertMatchesRegularExpression('/^rq_[a-z2-7]{16}$/', (string)$second->getRequestId());
        $this->assertSame([$first->getRequestId(), $second->getRequestId()], $this->sentIds());
    }

    public function testA4xxBodysRequestIdIsNeverTheXRequestId(): void
    {
        $this->assertSame('s1', RequestId::answered("HTTP/1.1 404 x\r\n", ['requestId' => 'dre_1'], 's1', 404));
        $this->assertSame('b1', RequestId::answered("HTTP/1.1 502 x\r\n", ['requestId' => 'b1'], 's1', 502));
        $this->assertSame('h1', RequestId::answered("HTTP/1.1 502 x\r\nx-request-id: h1\r\n", ['requestId' => 'b1'], 's1', 502));
    }

    public function testANetworkErrorCarriesTheIdSent(): void
    {
        $dr = new TouchqueDeviceRisk(new Config('tq_test_key', 'test_secret', 'http://127.0.0.1:1', 2000, fn () => 'mine-2'));
        try {
            $dr->check('dre_aaaaaaaaaaaaaaaaaaaaaa');
            $this->fail('a closed port must throw');
        } catch (TouchqueNetworkException $e) {
            $this->assertSame('mine-2', $e->getRequestId());
        }
    }
}
