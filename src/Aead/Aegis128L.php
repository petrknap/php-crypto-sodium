<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Aead;

use PetrKnap\HasRequirements\HasRequirements;

/* final */class Aegis128L extends Base
{
    use HasRequirements;

    public function __construct()
    {
        self::checkRequirements(
            functions: [
                'sodium_crypto_aead_aegis128l_keygen',
                'sodium_crypto_aead_aegis128l_encrypt',
                'sodium_crypto_aead_aegis128l_decrypt',
            ],
            constants: [
                'SODIUM_CRYPTO_AEAD_AEGIS128L_NPUBBYTES',
            ],
        );

        parent::__construct(
            keygen: 'sodium_crypto_aead_aegis128l_keygen',
            encrypt: 'sodium_crypto_aead_aegis128l_encrypt',
            decrypt: 'sodium_crypto_aead_aegis128l_decrypt',
            nonceBytes: constant('SODIUM_CRYPTO_AEAD_AEGIS128L_NPUBBYTES'),
        );
    }
}
