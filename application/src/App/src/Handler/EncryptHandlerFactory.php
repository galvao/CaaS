<?php

declare(strict_types=1);

namespace App\Handler;

use Mezzio\Router\RouterInterface;
use Psr\{
    Container\ContainerInterface,
    Http\Server\RequestHandlerInterface,
};
use Dotenv\Dotenv;

use function assert;

final class EncryptHandlerFactory
{
    public function __invoke(ContainerInterface $container): RequestHandlerInterface
    {
        (Dotenv::createImmutable(__DIR__ . '/../../../../'))->load();

        $router = $container->get(RouterInterface::class);
        assert($router instanceof RouterInterface);

        return new EncryptHandler($container::class, $router, $container->get('DbAdapter'));
    }
}
