<?php

declare(strict_types = 1);

namespace App\Service;

use \DateTimeImmutable;
use \DateInterval;

use ParagonIE\Paseto\{
    Builder,
    Exception\PasetoException,
    JsonToken,
    Keys\Base\AsymmetricPublicKey,
    Keys\Base\AsymmetricSecretKey,
    Keys\Base\SymmetricKey,
    Parser,
    Protocol\Version6,
    ProtocolCollection,
    Purpose,
    Rules\IssuedBy,
    Rules\ValidAt,
};

class TokenService
{
    private $contents;
    private $key;
    private $token;

    public function __construct(
        string $ipAddr,
        ?SymmetricKey $key = null,
        ?DateTimeImmutable $expiration = null
    )
    {
        $now = new DateTimeImmutable();

        $this->key = $key ?? new SymmetricKey(random_bytes(32));
        $expiration = $expiration ?? $now->add(new DateInterval($_ENV['TOKEN_TTL']));



        $this->token = (new Builder())
            ->setVersion(new Version6)
            ->setPurpose(Purpose::local())
            ->setIssuedAt()
            ->setNotBefore()
            ->setClaims([
                'ip_address' => $ipAddr,
            ]);

        $this->token->setKey($this->key);
        $this->token->setExpiration($expiration);
    }

    public function getToken(): Builder
    {
        return $this->token;
    }

    public function getKey(): SymmetricKey
    {
        return $this->key;
    }

    private function renew(DateTimeImmutable $expiration): void
    {
    }

    public function isValid(string $contents): bool
    {
        $parser = new Parser()
            ->setKey($this->key)
            ->addRule(new ValidAt)
            ->setPurpose(Purpose::local())
            ->setAllowedVersions(ProtocolCollection::v6());

        try {
            $token = $parser->parse($contents);
        } catch (PasetoException $ex) {
            throw $ex;
            return false;
        }

        return true;
    }
}
