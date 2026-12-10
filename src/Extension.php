<?php
/**
 * @link https://craftcms.com/
 * @copyright Copyright (c) Pixel & Tonic, Inc.
 * @license MIT
 */

namespace craft\sp;

use Craft;
use craft\controllers\AssetsController;
use craft\events\ExecuteGqlQueryEvent;
use craft\models\UpdateRelease;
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
use Throwable;
use yii\base\ActionEvent;
use yii\base\Application;
use yii\base\BootstrapInterface;
use yii\base\Controller;
use yii\base\Event;
use yii\web\BadRequestHttpException;
use craft\events\UpdateReleaseEvent;

/**
 * Security Patches Extension
 *
 * @author Pixel & Tonic, Inc. <support@pixelandtonic.com>
 */
class Extension implements BootstrapInterface
{
    private $handledVersions = [
        'craftcms/cms' => [
            '3.9.15',
            '4.14.15',
            '4.18.9',
            '5.6.17',
            '4.18.10',
            '5.11.2',
            '5.12.6',
        ],
        'craftcms/commerce' => [
            '4.12.5',
            '5.7.10',
        ],
    ];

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

    public function bootstrap($app)
    {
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
                /** @var UpdateRelease $release */
                $release = $event->sender;
                if (
                    isset($this->handledVersions[$event->update->packageName]) &&
                    in_array($release->version, $this->handledVersions[$event->update->packageName])
                ) {
                    $event->handled = true;
                }
            });
        }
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
