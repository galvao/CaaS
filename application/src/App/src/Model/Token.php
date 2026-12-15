<?php

declare(strict_types = 1);

namespace App\Model;

use \DateTimeImmutable;

use LaminasDbCompanion\Abstraction\ModelAbstraction;

class Token extends ModelAbstraction
{
    public ?int $access_id = null;
    public ?string $key_string = null;
    public ?string $password = null;
    public ?string $contents = null;
    public ?int $usage = null;
    public null|string|DateTimeImmutable $created_at = null;
    public null|string|DateTimeImmutable $updated_at = null;
    public null|string|DateTimeImmutable $expires_at = null;
    public null|string|DateTimeImmutable $renewed_at = null;
    public null|string|DateTimeImmutable $deleted_at = null;
}
