<?php

declare(strict_types=1);

use Laminas\Db\Adapter\AdapterServiceFactory;

return [
    'dependencies' => [
        'aliases' => [
        ],
        'invokables' => [
        ],
        'factories' => [
            'DbAdapter' => AdapterServiceFactory::class,
        ],
    ],
];
