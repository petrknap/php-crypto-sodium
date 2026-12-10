<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Aead;

use PetrKnap\CryptoSodium\CiphertextWithNonce;
use PetrKnap\CryptoSodium\CryptoSodiumTestCase;

final class Aegis256Test extends CryptoSodiumTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->instance = new Aegis256();
        $key = base64_decode('9+PiVpFGyLSks1UJlpgGL6VuxJ86zzaizKB5e0C3IE8=');
        $additionalData = 'AD';
        $ciphertextWithNonce = new CiphertextWithNonce(
            ciphertext: base64_decode('0v6FZzCojizmdfDsHyZjkD9+53/Z5ZhYPyzjgEbMrRXblnLkpY4EoV/uOTQM'),
            nonce: base64_decode('0iOpbUBX/v5sW0DVsX0QLJUis5g/2QbdwrqSoAoyFN0='),
        );
        $this->encryptArgsSet = [
            [self::MESSAGE, $key, $ciphertextWithNonce->nonce, $additionalData],
        ];
        $this->encrypted = $ciphertextWithNonce->toBinary();

        $this->decryptArgsSet = [
            [$this->encrypted, $key, null, $additionalData],
            [$ciphertextWithNonce, $key, null, $additionalData],
            [$ciphertextWithNonce->ciphertext, $key, $ciphertextWithNonce->nonce, $additionalData],
        ];
    }
}
