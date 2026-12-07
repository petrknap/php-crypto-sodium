<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Exception;

use Throwable;

/**
 * @internal exception constructor for exception based exception
 */
trait ExceptionWrapper
{
    public function __construct(Throwable $reason)
    {
        parent::__construct(
            message: $reason->getMessage(),
            code: $reason->getCode(),
            previous: $reason,
        );
    }
}
