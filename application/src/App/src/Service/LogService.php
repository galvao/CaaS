<?php

declare(strict_types = 1);

namespace App\Service;

use \DateTimeImmutable;
use \DateInterval;

use MonologWrapper\MonologWrapper;
use Monolog\Level;

class LogService
{
    public static function getLog()
    {
        MonologWrapper::$streams['default'] = Level::Info;
        
        MonologWrapper::$processors[] = new \Monolog\Processor\WebProcessor(null, [
            'ip'          => 'REMOTE_ADDR',
            'x-ip'        => 'HTTP_X_FORWARDED_FOR',
            'http_method' => 'REQUEST_METHOD',
            'url'         => 'REQUEST_URI',
        ]);

        return MonologWrapper::getInstance(__DIR__ . '/../../../../data/log', 'caas-logger');
    }
}
