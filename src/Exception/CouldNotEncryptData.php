<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Exception;

use PetrKnap\Shorts\Exception\CouldNotProcessData;

/**
 * @extends CouldNotProcessData<string>
 *
 * @todo do not extend {@see CouldNotProcessData} and move shorts into dev-reqs
 */
final class CouldNotEncryptData extends CouldNotProcessData implements CryptoSodiumException
{
    use DataWrapper;
}
