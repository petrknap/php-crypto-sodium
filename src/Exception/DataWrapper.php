<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Exception;

use Throwable;

/**
 * @internal exception constructor for data based exception
 */
trait DataWrapper
{
    public function __construct(
        string $method,
        /* public readonly */string $data,
        /* public readonly */Throwable|null $reason = null,
    ) {
        parent::__construct(method: $method, data: $data, reason: $reason);
    }
}
