<?php

declare(strict_types = 1);

namespace App\Model;

use \DateTimeImmutable;

use LaminasDbCompanion\Abstraction\ModelAbstraction;

class Access extends ModelAbstraction
{
    public ?int $id = null;
    public ?string $ip_address = null;
    public null|string|DateTimeImmutable $created_at = null;
    public null|string|DateTimeImmutable $blocked_at = null;
    public null|string|DateTimeImmutable $deleted_at = null;
}
