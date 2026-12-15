<?php
declare(strict_types = 1);

namespace App\Middleware;

use \DateTimeImmutable;

use Laminas\{
    Db\Adapter\Adapter,
    Db\Sql\Predicate\Predicate,
    Diactoros\Response\EmptyResponse,
};

use LaminasDbCompanion\DataGateway;

use Psr\Http\{
    Message\ResponseInterface,
    Message\ServerRequestInterface,
    Server\MiddlewareInterface,
    Server\RequestHandlerInterface,
};

use App\{
    Handler\SignupHandler,
    Model\Access,
    Model\Token,
};

class CounterMiddleware implements MiddlewareInterface
{
    private $dbAdapter;

    public function __construct($db)
    {
        $this->dbAdapter = $db;
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if ($request->getRequestTarget() === '/v1/signup' or $request->getRequestTarget() === '/v1/token') {
            return $handler->handle($request);
        }

        if (empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $ipAddr = $_SERVER['REMOTE_ADDR'];
        } else {
            $ipAddr = $_SERVER['HTTP_X_FORWARDED_FOR'];
        }

        if (empty($ipAddr)) {
            return new EmptyResponse(401, ['caas-reason' => 'No IP address to signup.']);
        }

        if (filter_var($ipAddr, FILTER_VALIDATE_IP) == false) {
            return new EmptyResponse(401, ['caas-reason' => 'Invalid IP address.']);
        }

        $data = new Access([
            'ip_address' => bin2hex(
                sodium_crypto_secretbox(
                    $ipAddr,
                    hex2bin($_ENV['API_CRYPTO_NONCE']),
                    hex2bin($_ENV['API_CRYPTO_KEY'])
                )
            ),
        ]);

        $dgw = new DataGateway($this->dbAdapter);

        $recordSet = $dgw->fetch(
            $data,
            null,
            new Predicate()->equalTo('ip_address', $data->ip_address),
        );

        if (count($recordSet) === 0) {
            return new EmptyResponse(401, ['caas-reason' => 'Invalid IP address.']);
        }

        $id = ($recordSet[0])->id;

        $recordSet = $dgw->fetch(
            new Token(),
            null,
            new Predicate()->equalTo('access_id', $id),
        );

        $record = $recordSet[0];

        $now = new DateTimeImmutable();

        $data = new Token([
            'access_id' => $record->access_id,
            'usage' => $record->usage + 1,
            'updated_at' => $now->format(SignupHandler::DTF),
        ]);

        $dgw->update(
            $data,
            null,
            new Predicate()->equalTo('access_id', $record->access_id),
        );

        return $handler->handle($request);
    }
}

