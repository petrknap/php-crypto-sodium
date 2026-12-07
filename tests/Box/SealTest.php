<?php

declare(strict_types=1);

namespace PetrKnap\CryptoSodium\Box;

use PetrKnap\CryptoSodium\CiphertextWithNonce;
use PetrKnap\CryptoSodium\CryptoSodiumTestCase;

final class SealTest extends CryptoSodiumTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->instance = new Seal();
        $keyPair = $this->instance->generateKeyPair(base64_decode('o8DJ9Tp7MT0nOjzzpnrjNQswHHJgwVKrtGgzwWlflaM='));
        $ciphertextWithNonce = new CiphertextWithNonce(
            ciphertext: base64_decode('lUcsz7wo7vyzexAI7Uo/KnmxOMJ3Zx7pSMxZ4xQRngXEeDt4K+Tu8NVaxbeXbiK2CSCl0G8TSGKMF03WlQ=='),
            nonce: '',
        );

        $this->encryptArgsSet = [
            // crypto_box_seal manages nonce automatically and can not be tested on encryption side
        ];
        $publicKey = $this->instance->extractPublicKey($keyPair);
        $this->encrypted = $this->instance->encrypt(
            self::MESSAGE,
            $publicKey,
        )->toBinary();

        $this->decryptArgsSet = [
            [$this->encrypted, $keyPair],
            [$ciphertextWithNonce, $keyPair],
            [$ciphertextWithNonce->ciphertext, $keyPair, $ciphertextWithNonce->nonce],
        ];
    }
}
