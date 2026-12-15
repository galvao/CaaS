<?php

declare(strict_types = 1);

namespace App\Model;

class AbstractModel
{
    protected array $attributes = [];

    public function __construct(array $data = [])
    {
        $this->attributes = get_object_vars($this);
        $this->hydrate($data);
    }

    protected function hydrate(array $data): void
    {
        $indexes = array_keys($this->attributes);

        foreach ($data as $key => $value) {
            if (in_array($key, $indexes)) {
                ($this)->$key = $value;
            }
        }
    }

    public function extract(): array
    {
        return get_object_vars($this);
    }
}
