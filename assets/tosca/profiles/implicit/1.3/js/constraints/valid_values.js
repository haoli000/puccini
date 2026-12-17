// [TOSCA-Simple-Profile-YAML-v1.3] @ 3.6.3
// [TOSCA-Simple-Profile-YAML-v1.2] @ 3.6.3
// [TOSCA-Simple-Profile-YAML-v1.1] @ 3.5.2
// [TOSCA-Simple-Profile-YAML-v1.0] @ 3.5.2

// TOSCA 1.x operator: "valid_values: <list>"
// The list is spread into the arguments (the grammar rejects operands that are not lists)

const tosca = require('tosca.lib.utils');

exports.validate = function(v) {
    for (let i = 1; i < arguments.length; i++) {
        if (equals(v, arguments[i])) {
            return true;
        }
    }
    return false;
};

function equals(v1, v2) {
    if (isScalar(v1) && isScalar(v2)) {
        return tosca.compare(v1, v2) === 0;
    }
    if (isScalar(v1) && (typeof v2 === 'string')) {
        const parsed = tosca.tryParseScalar(v2, v1);
        return !!parsed && (tosca.compare(v1, parsed) === 0);
    }
    if (isScalar(v2) && (typeof v1 === 'string')) {
        const parsed = tosca.tryParseScalar(v1, v2);
        return !!parsed && (tosca.compare(parsed, v2) === 0);
    }
    return tosca.getComparable(v1) === tosca.getComparable(v2);
}

function isScalar(v) {
    return (v !== null) && (typeof v === 'object') && (v.$number !== undefined);
}
