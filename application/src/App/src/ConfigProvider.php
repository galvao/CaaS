<?php

declare(strict_types=1);

namespace App;

class ConfigProvider
{
    public function __invoke(): array
    {
        return [
            'dependencies' => $this->getDependencies(),
            'templates'    => $this->getTemplates(),
        ];
    }

    public function getDependencies(): array
    {
        return [
            'invokables' => [
            ],
            'factories'  => [
                Handler\DecryptHandler::class => Handler\DecryptHandlerFactory::class,
                Handler\EncryptHandler::class => Handler\EncryptHandlerFactory::class,
                Handler\HashHandler::class => Handler\HashHandlerFactory::class,
                Handler\SignupHandler::class => Handler\SignupHandlerFactory::class,
                Handler\TokenHandler::class => Handler\TokenHandlerFactory::class,
                Middleware\AuthMiddleware::class => Middleware\AuthFactory::class,
                Middleware\CounterMiddleware::class => Middleware\CounterFactory::class,
                Middleware\HeaderValidateMiddleware::class => Middleware\HeaderValidateFactory::class,
            ],
        ];
    }

    public function getTemplates(): array
    {
        return [
            'paths' => [
                'app'    => [__DIR__ . '/../templates/app'],
                'error'  => [__DIR__ . '/../templates/error'],
                'layout' => [__DIR__ . '/../templates/layout'],
            ],
        ];
    }
}
