<?php
/**
 * @link https://craftcms.com/
 * @copyright Copyright (c) Pixel & Tonic, Inc.
 * @license MIT
 */

namespace craft\sp;

use Craft;
use craft\controllers\AppController;
use craft\controllers\AssetsController;
use craft\events\ExecuteGqlQueryEvent;
use craft\helpers\UrlHelper;
use craft\models\UpdateRelease;
use craft\services\Api;
use craft\services\Gql;
use craft\web\Application as WebApplication;
use GraphQL\Language\AST\ArgumentNode;
use GraphQL\Language\AST\FieldNode;
use GraphQL\Language\AST\FragmentDefinitionNode;
use GraphQL\Language\AST\ListValueNode;
use GraphQL\Language\AST\Node;
use GraphQL\Language\AST\NodeKind;
use GraphQL\Language\AST\NullValueNode;
use GraphQL\Language\AST\ObjectValueNode;
use GraphQL\Language\AST\OperationDefinitionNode;
use GraphQL\Language\AST\VariableNode;
use GraphQL\Language\Parser;
use GraphQL\Language\Visitor;
use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Throwable;
use yii\base\ActionEvent;
use yii\base\Application;
use yii\base\BootstrapInterface;
use yii\base\Controller;
use yii\base\Event;
use yii\web\BadRequestHttpException;
use yii\web\Response;
use craft\events\UpdateReleaseEvent;

/**
 * Security Patches Extension
 *
 * @author Pixel & Tonic, Inc. <support@pixelandtonic.com>
 */
class Extension implements BootstrapInterface
{
    private $criteriaKeys = [
        'contenttable',
        'from',
        'groupby',
        'having',
        'indexby',
        'join',
        'params',
        'select',
        'selectoption',
        'union',
        'where',
        'with',
        'withqueries',
    ];

    /**
     * @var array The advisories this extension mitigates, with the releases that fix them for each package. Craft
     * Console stops counting an advisory against an install once the install reports that it's mitigated, and Craft
     * doesn't flag the releases that fix them as critical updates.
     */
    private $mitigations = [
        // CVE-2024-56145
        'GHSA-2p6p-9rc9-62j9' => [
            'craftcms/cms' => ['3.9.14', '4.13.2', '5.5.2'],
        ],
        // CVE-2025-32432
        'GHSA-f3gw-9ww9-jmc3' => [
            'craftcms/cms' => ['3.9.15', '4.14.15', '5.6.17'],
        ],
        'GHSA-qcvp-ggx3-97r6' => [
            'craftcms/cms' => ['4.18.9', '5.11.2'],
        ],
        'GHSA-vr5f-x4ch-vcpx' => [
            'craftcms/cms' => ['4.18.10', '5.12.6'],
        ],
        'GHSA-fq7x-r2p3-q6vp' => [
            'craftcms/commerce' => ['4.12.5', '5.7.10'],
        ],
        'GHSA-mjj9-pjh4-r48g' => [
            'craftcms/cms' => ['4.18.10', '5.12.6'],
        ],
    ];

    public function bootstrap($app)
    {
        $this->addApiHeaders($app);

        // CVE-2024-56145
        Event::on(Application::class, WebApplication::EVENT_INIT, function() {
            if (
                !Craft::$app->getRequest()->getIsConsoleRequest() &&
                !empty($_SERVER['argv'])
            ) {
                throw new BadRequestHttpException('argv not accepted on web requests.');
            }
        });

        // GHSA-qcvp-ggx3-97r6
        Event::on(Application::class, WebApplication::EVENT_INIT, function() {
            $request = Craft::$app->getRequest();
            if (
                !$request->getIsConsoleRequest() &&
                (
                    $this->containsSearchConfig($request->getQueryParams()) ||
                    $this->containsSearchConfig($request->getBodyParams())
                )
            ) {
                throw new BadRequestHttpException('Search query configs not accepted on web requests.');
            }
        });

        // GHSA-vr5f-x4ch-vcpx, GHSA-fq7x-r2p3-q6vp, GHSA-mjj9-pjh4-r48g
        Event::on(Gql::class, Gql::EVENT_BEFORE_EXECUTE_GQL_QUERY, function(ExecuteGqlQueryEvent $event) {
            if ($this->checkGqlQuery($event->query, $event->variables ?: [])) {
                throw new BadRequestHttpException('Invalid request.');
            }
        });

        // GHSA-fq7x-r2p3-q6vp, GHSA-mjj9-pjh4-r48g
        Event::on(Application::class, WebApplication::EVENT_INIT, function() {
            $request = Craft::$app->getRequest();
            if (
                !$request->getIsConsoleRequest() &&
                (
                    $this->checkParams($request->getQueryParams()) ||
                    $this->checkParams($request->getBodyParams())
                )
            ) {
                throw new BadRequestHttpException('Invalid request.');
            }
        });

        // GHSA-f3gw-9ww9-jmc3
        Event::on(AssetsController::class, Controller::EVENT_BEFORE_ACTION, function(ActionEvent $event) {
            if ($event->action->id === 'generate-transform') {
                $handle = Craft::$app->request->getBodyParam('handle');
                if ($handle && !is_string($handle)) {
                    throw new BadRequestHttpException('Invalid transform handle.');
                }
            }
        });

        if (
            class_exists(UpdateRelease::class) &&
            defined(sprintf('%s::EVENT_IS_CRITICAL', UpdateRelease::class))
        ) {
            Event::on(UpdateRelease::class, UpdateRelease::EVENT_IS_CRITICAL, function(UpdateReleaseEvent $event) {
                // Releases that fix an advisory this extension mitigates aren't critical for this install
                /** @var UpdateRelease $release */
                $release = $event->sender;
                foreach ($this->mitigations as $packages) {
                    if (in_array($release->version, $packages[$event->update->packageName] ?? [], true)) {
                        $event->handled = true;
                        break;
                    }
                }
            });
        }
    }

    /**
     * Adds headers to the Craft API requests that Craft sends from PHP and from the control panel's JavaScript.
     *
     * @param Application $app
     */
    private function addApiHeaders($app)
    {
        // Requests from PHP go through the API service's Guzzle client
        if ($app->has('api', true)) {
            $this->addApiMiddleware(Craft::$app->getApi()->client);
        } else {
            // Wrap the service's definition, which a project can override, so requests that never call the API don't
            // create it
            $definition = $app->getComponents()['api'] ?? null;
            if ($definition !== null) {
                $app->set('api', function() use ($definition) {
                    /** @var Api $api */
                    $api = Craft::createObject($definition);
                    $this->addApiMiddleware($api->client);
                    return $api;
                });
            }
        }

        // Requests from JavaScript get their headers from the app/api-headers action, and then from each
        // app/process-api-response-headers response
        Event::on(AppController::class, Controller::EVENT_AFTER_ACTION, function(ActionEvent $event) {
            if (
                in_array($event->action->id, ['api-headers', 'process-api-response-headers'], true) &&
                $event->result instanceof Response &&
                is_array($event->result->data)
            ) {
                $event->result->data += $this->apiHeaders();
                if (isset($event->result->data['X-Craft-Health'])) {
                    $event->result->data['X-Craft-Health'] = $this->withHealthFields($event->result->data['X-Craft-Health']);
                }
            }
        });
    }

    /**
     * @param Client|null $client
     */
    private function addApiMiddleware($client)
    {
        $handler = $client ? $client->getConfig('handler') : null;
        if (!$handler instanceof HandlerStack) {
            return;
        }

        $handler->push(Middleware::mapRequest(function(RequestInterface $request) {
            foreach ($this->apiHeaders() as $name => $value) {
                if (!$request->hasHeader($name)) {
                    $request = $request->withHeader($name, $value);
                }
            }
            if ($request->hasHeader('X-Craft-Health')) {
                $request = $request->withHeader('X-Craft-Health', $this->withHealthFields($request->getHeaderLine('X-Craft-Health')));
            }
            return $request;
        }), 'security-patches');

        // Pushed after Guzzle's http_errors middleware, so it also sees error responses, which Craft processes too
        $handler->push(Middleware::mapResponse(function(ResponseInterface $response) {
            return $this->handleAllowTrials($response);
        }), 'security-patches-allow-trials');
    }

    /**
     * Adds `disallowRobots` and `enableTwigSandbox` to an `X-Craft-Health` header, if Craft didn't.
     *
     * The Craft API only sends `X-Craft-Allow-Trials` to console requests that report `disallowRobots`, because it
     * means the install handles the header on console requests. This extension does, with [[handleAllowTrials()]].
     *
     * `enableTwigSandbox` is only added for Craft versions that have the setting (4.17.0+ and 5.9.0+).
     *
     * @param string $health
     * @return string
     */
    private function withHealthFields(string $health): string
    {
        $generalConfig = Craft::$app->getConfig()->getGeneral();
        if (!preg_match('/(^|,)\s*disallowRobots:/', $health)) {
            $health .= sprintf(',disallowRobots:%d', $generalConfig->disallowRobots);
        }
        if (property_exists($generalConfig, 'enableTwigSandbox') && !preg_match('/(^|,)\s*enableTwigSandbox:/', $health)) {
            $health .= sprintf(',enableTwigSandbox:%d', $generalConfig->enableTwigSandbox);
        }
        return $health;
    }

    /**
     * Handles a Craft API response's `X-Craft-Allow-Trials` header on console requests.
     *
     * Craft caches the header under the request's hostname, which console requests don't have, so they throw an
     * exception (craftcms/cms#21655). This caches it under the control panel's host instead, as Craft does with the
     * license info, and removes it from the response.
     *
     * @param ResponseInterface $response
     * @return ResponseInterface
     */
    private function handleAllowTrials(ResponseInterface $response): ResponseInterface
    {
        if (!$response->hasHeader('X-Craft-Allow-Trials') || !Craft::$app->getRequest()->getIsConsoleRequest()) {
            return $response;
        }

        try {
            $baseCpUrl = $this->absoluteUrl(Craft::$app->getConfig()->getGeneral()->baseCpUrl);
            $host = $baseCpUrl ? parse_url($baseCpUrl, PHP_URL_HOST) : null;
            if ($host) {
                $value = $response->getHeaderLine('X-Craft-Allow-Trials');
                // Craft 3 caches a boolean, and later versions an integer
                $value = version_compare(Craft::$app->getVersion(), '4.0.0-alpha', '<') ? (bool)$value : (int)$value;
                Craft::$app->getCache()->set('editionTestableDomain@' . strtolower($host), $value, 31536000);
            }
        } catch (Throwable $e) {
            Craft::warning("Couldn’t cache the Craft API’s trial info: {$e->getMessage()}", __METHOD__);
        }

        return $response->withoutHeader('X-Craft-Allow-Trials');
    }

    /**
     * Returns the headers this extension adds to Craft API requests. Headers that Craft already sends keep Craft's
     * values.
     *
     * `X-Craft-Mitigations` lists the advisories this extension mitigates that affect the installed versions. The
     * others are the headers that Craft 4.18.10 and 5.12.6 started sending, so older installs send them too.
     *
     * @return string[]
     */
    private function apiHeaders(): array
    {
        $headers = [];

        try {
            if (!Craft::$app->getIsInstalled()) {
                return $headers;
            }

            $mitigations = $this->installMitigations();
            if (!empty($mitigations)) {
                $headers['X-Craft-Mitigations'] = implode(',', $mitigations);
            }

            if ($systemUid = Craft::$app->getSystemUid()) {
                $headers['X-Craft-System-Uid'] = $systemUid;
            }
            $primarySite = Craft::$app->getSites()->getPrimarySite();
            if ($primarySiteUrl = $this->absoluteUrl($primarySite->getBaseUrl())) {
                $headers['X-Craft-Primary-Site-Url'] = $primarySiteUrl;
            }
            // The control panel URL can contain the cpTrigger, so it's only sent over HTTPS
            if (
                stripos(Craft::$app->baseApiUrl, 'https://') === 0 &&
                ($cpUrl = $this->absoluteUrl(UrlHelper::removeParam(UrlHelper::cpUrl(), 'site')))
            ) {
                $headers['X-Craft-Cp-Url'] = $cpUrl;
            }
            $generalConfig = Craft::$app->getConfig()->getGeneral();
            $headers['X-Craft-Health'] = sprintf('devMode:%d,allowAdminChanges:%d,disallowRobots:%d', $generalConfig->devMode, $generalConfig->allowAdminChanges, $generalConfig->disallowRobots);
            // Web requests send the request's host, so console requests send the control panel's
            if (
                Craft::$app->getRequest()->getIsConsoleRequest() &&
                ($baseCpUrl = $this->absoluteUrl($generalConfig->baseCpUrl))
            ) {
                $headers['X-Craft-Host'] = strtolower(UrlHelper::hostInfo($baseCpUrl));
            }
        } catch (Throwable $e) {
            Craft::warning("Couldn’t get install info for the Craft API: {$e->getMessage()}", __METHOD__);
        }

        return $headers;
    }

    /**
     * Returns the IDs of the advisories this extension mitigates that affect the installed versions.
     *
     * @return string[]
     */
    private function installMitigations(): array
    {
        $installed = [];
        $ids = [];

        foreach ($this->mitigations as $id => $packages) {
            foreach ($packages as $package => $fixedVersions) {
                if (!array_key_exists($package, $installed)) {
                    $installed[$package] = $this->installedVersion($package);
                }
                if ($installed[$package] !== null && $this->isAffected($installed[$package], $fixedVersions)) {
                    $ids[] = $id;
                    break;
                }
            }
        }

        return $ids;
    }

    /**
     * Returns the installed version of Craft or a plugin, by its package name.
     *
     * @param string $package
     * @return string|null
     */
    private function installedVersion(string $package)
    {
        if ($package === 'craftcms/cms') {
            return Craft::$app->getVersion();
        }

        // Disabled plugins count too, as they do in the X-Craft-System header
        foreach (Craft::$app->getPlugins()->getAllPluginInfo() as $info) {
            if (!empty($info['isInstalled']) && ($info['packageName'] ?? null) === $package) {
                return $info['version'] ?? null;
            }
        }

        return null;
    }

    /**
     * Returns whether a version comes before the release that fixes an advisory in its major version.
     *
     * @param string $version
     * @param string[] $fixedVersions
     * @return bool
     */
    private function isAffected(string $version, array $fixedVersions): bool
    {
        foreach ($fixedVersions as $fixedVersion) {
            if ((int)$fixedVersion === (int)$version && version_compare($version, $fixedVersion, '<')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns a URL if it's an absolute HTTP or HTTPS URL with no spaces or control characters.
     *
     * @param string|null $url
     * @return string|null
     */
    private function absoluteUrl($url)
    {
        if (!is_string($url) || !preg_match('/^https?:\/\/[\x21-\x7E]+\z/i', $url)) {
            return null;
        }
        return $url;
    }

    /**
     * Returns whether the given request params contain a nested array with `query` and `attribute` keys,
     * which element queries would treat as a search query config.
     *
     * @param array $params
     * @return bool
     */
    private function containsSearchConfig(array $params): bool
    {
        foreach ($params as $value) {
            if (
                is_array($value) &&
                (isset($value['query'], $value['attribute']) || $this->containsSearchConfig($value))
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param string $query
     * @param array $variables
     * @return bool
     */
    private function checkGqlQuery(string $query, array $variables): bool
    {
        if (!preg_match('/relatedTo|hasVariant|hasProduct|where|join|having|groupBy|union|select|from|indexBy|params|withQueries|contentTable|orderBy|search|with/i', $query)) {
            return false;
        }

        try {
            $document = Parser::parse($query, ['noLocation' => true]);
        } catch (Throwable $e) {
            return false;
        }

        $candidates = [];
        foreach ($variables as $name => $value) {
            $candidates[$name] = [$value];
        }
        foreach ($document->definitions as $definition) {
            if ($definition instanceof OperationDefinitionNode) {
                foreach ($definition->variableDefinitions as $variableDefinition) {
                    $name = $variableDefinition->variable->name->value;
                    if (!array_key_exists($name, $variables) && $variableDefinition->defaultValue) {
                        $candidates[$name][] = $this->gqlValue($variableDefinition->defaultValue, []);
                    }
                }
            }
        }

        $found = false;
        $check = function(Node $node, $key, $parent, $path, $ancestors) use ($candidates, &$found) {
            $name = strtolower($node->name->value);
            if (preg_match('/^relatedto|^hasvariant$|^hasproduct$/', $name)) {
                if ($this->checkGqlValue($node->value, $candidates)) {
                    $found = true;
                    return Visitor::stop();
                }
                return Visitor::skipNode();
            }
            if (
                $node instanceof ArgumentNode &&
                !$this->isMutationField($ancestors) &&
                $this->checkGqlField($name, $node->value, $candidates, true)
            ) {
                $found = true;
                return Visitor::stop();
            }
            return null;
        };

        Visitor::visit($document, [
            NodeKind::ARGUMENT => $check,
            NodeKind::OBJECT_FIELD => $check,
        ]);

        return $found;
    }

    /**
     * @param Node $node
     * @param array $candidates
     * @return bool
     */
    private function checkGqlValue(Node $node, array $candidates): bool
    {
        if ($node instanceof VariableNode) {
            foreach ($candidates[$node->name->value] ?? [] as $value) {
                if ($this->checkCriteria($value)) {
                    return true;
                }
            }
            return false;
        }

        if ($node instanceof ListValueNode) {
            foreach ($node->values as $item) {
                if ($this->checkGqlValue($item, $candidates)) {
                    return true;
                }
            }
            return false;
        }

        if ($node instanceof ObjectValueNode) {
            foreach ($node->fields as $field) {
                if ($this->checkGqlField(strtolower($field->name->value), $field->value, $candidates, false)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param string $key
     * @param Node $value
     * @param array $candidates
     * @param bool $isArgument
     * @return bool
     */
    private function checkGqlField(string $key, Node $value, array $candidates, bool $isArgument): bool
    {
        if (in_array($key, $this->criteriaKeys, true) && !($isArgument && $key === 'with')) {
            return true;
        }

        if ($key === 'orderby' || $key === 'search') {
            $values = $value instanceof VariableNode ?
                ($candidates[$value->name->value] ?? [null]) :
                [$this->gqlValue($value, [])];
            foreach ($values as $item) {
                if ($key === 'orderby' ? !$this->checkOrderBy($item) : ($item !== null && !is_string($item))) {
                    return true;
                }
            }
        }

        return (!$isArgument || $key === 'with') && $this->checkGqlValue($value, $candidates);
    }

    /**
     * @param array $ancestors
     * @return bool
     */
    private function isMutationField(array $ancestors): bool
    {
        $field = false;
        for ($i = count($ancestors) - 1; $i >= 0; $i--) {
            $ancestor = $ancestors[$i];
            if ($ancestor instanceof FieldNode) {
                if ($field) {
                    return false;
                }
                $field = true;
            } elseif ($ancestor instanceof OperationDefinitionNode) {
                return $field && $ancestor->operation === 'mutation';
            } elseif ($ancestor instanceof FragmentDefinitionNode) {
                return $field && $ancestor->typeCondition->name->value === 'Mutation';
            }
        }

        return false;
    }

    /**
     * @param Node $node
     * @param array $variables
     * @return mixed
     */
    private function gqlValue(Node $node, array $variables)
    {
        if ($node instanceof VariableNode) {
            return $variables[$node->name->value] ?? null;
        }
        if ($node instanceof ObjectValueNode) {
            $value = [];
            foreach ($node->fields as $field) {
                $value[$field->name->value] = $this->gqlValue($field->value, $variables);
            }
            return $value;
        }
        if ($node instanceof ListValueNode) {
            $value = [];
            foreach ($node->values as $item) {
                $value[] = $this->gqlValue($item, $variables);
            }
            return $value;
        }
        if ($node instanceof NullValueNode) {
            return null;
        }
        return $node->value ?? null;
    }

    /**
     * @param array $params
     * @return bool
     */
    private function checkParams(array $params): bool
    {
        foreach ($params as $key => $value) {
            if (!is_array($value)) {
                continue;
            }
            if (
                is_string($key) && in_array(strtolower($key), ['hasvariant', 'hasproduct', 'with'], true) ?
                    $this->checkCriteria($value) :
                    $this->checkParams($value)
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param mixed $criteria
     * @return bool
     */
    private function checkCriteria($criteria): bool
    {
        if (!is_array($criteria)) {
            return false;
        }

        foreach ($criteria as $key => $value) {
            if (is_string($key)) {
                $lowerKey = strtolower($key);
                if (
                    in_array($lowerKey, $this->criteriaKeys, true) ||
                    strncmp($key, 'on ', 3) === 0 ||
                    strncmp($key, 'as ', 3) === 0 ||
                    ($lowerKey === 'orderby' && !$this->checkOrderBy($value)) ||
                    ($lowerKey === 'search' && $value !== null && !is_string($value))
                ) {
                    return true;
                }
            }

            if ($this->checkCriteria($value)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param mixed $orderBy
     * @return bool
     */
    private function checkOrderBy($orderBy): bool
    {
        if ($orderBy === null || $orderBy === '') {
            return true;
        }
        if (!is_string($orderBy)) {
            return false;
        }
        $orderBy = trim($orderBy);
        if (in_array(strtolower($orderBy), ['rand()', 'random()'], true)) {
            return true;
        }
        foreach (preg_split('/\s*,\s*/', $orderBy) as $chunk) {
            if ($chunk !== '' && !preg_match('/^\w+(\.\w+)?(\s+(asc|desc))?$/i', $chunk)) {
                return false;
            }
        }

        return true;
    }
}
