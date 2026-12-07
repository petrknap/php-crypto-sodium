<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Exception;

use RuntimeException;

final class CouldNotEraseData extends RuntimeException implements DataEraserException
{
    use ExceptionWrapper;
}
