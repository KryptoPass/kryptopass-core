//! The `plural=` expression of a catalog's `Plural-Forms` header: the C subset
//! gettext allows (`n`, integers, `! * / % + - < <= > >= == != && || ?:` and
//! parentheses), parsed once and evaluated for each count.

/// Deepest nesting accepted, so a hostile header cannot exhaust the stack.
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Plural {
    N,
    Number(u64),
    Not(Box<Plural>),
    Binary(Operator, Box<Plural>, Box<Plural>),
    Choice(Box<Plural>, Box<Plural>, Box<Plural>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operator {
    Multiply,
    Divide,
    Remainder,
    Add,
    Subtract,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Equal,
    NotEqual,
    And,
    Or,
}

impl Plural {
    /// English and most languages: the second form unless `n` is 1.
    pub(crate) fn germanic() -> Self {
        Plural::Binary(
            Operator::NotEqual,
            Box::new(Plural::N),
            Box::new(Plural::Number(1)),
        )
    }

    /// Reads the `plural=` part of a `Plural-Forms` value.
    pub(crate) fn parse_header(value: &str) -> Option<Self> {
        let expression = value
            .split(';')
            .find_map(|part| part.trim().strip_prefix("plural="))?;
        Self::parse(expression)
    }

    pub(crate) fn parse(expression: &str) -> Option<Self> {
        let tokens = tokenize(expression)?;
        let mut parser = Parser {
            tokens: &tokens,
            position: 0,
        };
        let plural = parser.ternary(0)?;
        (parser.position == tokens.len()).then_some(plural)
    }

    /// The form index for `n`.
    pub(crate) fn evaluate(&self, n: u64) -> u64 {
        match self {
            Plural::N => n,
            Plural::Number(value) => *value,
            Plural::Not(inner) => u64::from(inner.evaluate(n) == 0),
            Plural::Choice(condition, then, otherwise) => {
                if condition.evaluate(n) != 0 {
                    then.evaluate(n)
                } else {
                    otherwise.evaluate(n)
                }
            }
            Plural::Binary(operator, left, right) => {
                let (a, b) = (left.evaluate(n), right.evaluate(n));
                match operator {
                    Operator::Multiply => a.wrapping_mul(b),
                    Operator::Divide => a.checked_div(b).unwrap_or(0),
                    Operator::Remainder => a.checked_rem(b).unwrap_or(0),
                    Operator::Add => a.wrapping_add(b),
                    Operator::Subtract => a.wrapping_sub(b),
                    Operator::Less => u64::from(a < b),
                    Operator::LessEqual => u64::from(a <= b),
                    Operator::Greater => u64::from(a > b),
                    Operator::GreaterEqual => u64::from(a >= b),
                    Operator::Equal => u64::from(a == b),
                    Operator::NotEqual => u64::from(a != b),
                    Operator::And => u64::from(a != 0 && b != 0),
                    Operator::Or => u64::from(a != 0 || b != 0),
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    N,
    Number(u64),
    Operator(Operator),
    Not,
    Question,
    Colon,
    Open,
    Close,
}

fn tokenize(text: &str) -> Option<Vec<Token>> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied();
        let (token, width) = match (byte, next) {
            (b' ' | b'\t' | b'\n' | b'\r', _) => {
                index += 1;
                continue;
            }
            (b'n', _) => (Token::N, 1),
            (b'0'..=b'9', _) => {
                let digits = bytes[index..]
                    .iter()
                    .take_while(|byte| byte.is_ascii_digit())
                    .count();
                let value = std::str::from_utf8(&bytes[index..index + digits])
                    .ok()?
                    .parse()
                    .ok()?;
                (Token::Number(value), digits)
            }
            (b'<', Some(b'=')) => (Token::Operator(Operator::LessEqual), 2),
            (b'>', Some(b'=')) => (Token::Operator(Operator::GreaterEqual), 2),
            (b'=', Some(b'=')) => (Token::Operator(Operator::Equal), 2),
            (b'!', Some(b'=')) => (Token::Operator(Operator::NotEqual), 2),
            (b'&', Some(b'&')) => (Token::Operator(Operator::And), 2),
            (b'|', Some(b'|')) => (Token::Operator(Operator::Or), 2),
            (b'<', _) => (Token::Operator(Operator::Less), 1),
            (b'>', _) => (Token::Operator(Operator::Greater), 1),
            (b'*', _) => (Token::Operator(Operator::Multiply), 1),
            (b'/', _) => (Token::Operator(Operator::Divide), 1),
            (b'%', _) => (Token::Operator(Operator::Remainder), 1),
            (b'+', _) => (Token::Operator(Operator::Add), 1),
            (b'-', _) => (Token::Operator(Operator::Subtract), 1),
            (b'!', _) => (Token::Not, 1),
            (b'?', _) => (Token::Question, 1),
            (b':', _) => (Token::Colon, 1),
            (b'(', _) => (Token::Open, 1),
            (b')', _) => (Token::Close, 1),
            _ => return None,
        };
        tokens.push(token);
        index += width;
    }
    Some(tokens)
}

struct Parser<'a> {
    tokens: &'a [Token],
    position: usize,
}

/// Binding strength of each binary operator, C's order.
fn precedence(operator: Operator) -> u8 {
    match operator {
        Operator::Or => 1,
        Operator::And => 2,
        Operator::Equal | Operator::NotEqual => 3,
        Operator::Less | Operator::LessEqual | Operator::Greater | Operator::GreaterEqual => 4,
        Operator::Add | Operator::Subtract => 5,
        Operator::Multiply | Operator::Divide | Operator::Remainder => 6,
    }
}

impl Parser<'_> {
    fn peek(&self) -> Option<Token> {
        self.tokens.get(self.position).copied()
    }

    fn ternary(&mut self, depth: usize) -> Option<Plural> {
        if depth > MAX_DEPTH {
            return None;
        }
        let condition = self.binary(1, depth + 1)?;
        if self.peek() != Some(Token::Question) {
            return Some(condition);
        }
        self.position += 1;
        let then = self.ternary(depth + 1)?;
        if self.peek() != Some(Token::Colon) {
            return None;
        }
        self.position += 1;
        let otherwise = self.ternary(depth + 1)?;
        Some(Plural::Choice(
            Box::new(condition),
            Box::new(then),
            Box::new(otherwise),
        ))
    }

    fn binary(&mut self, minimum: u8, depth: usize) -> Option<Plural> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut left = self.unary(depth + 1)?;
        while let Some(Token::Operator(operator)) = self.peek() {
            let strength = precedence(operator);
            if strength < minimum {
                break;
            }
            self.position += 1;
            let right = self.binary(strength + 1, depth + 1)?;
            left = Plural::Binary(operator, Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn unary(&mut self, depth: usize) -> Option<Plural> {
        if depth > MAX_DEPTH {
            return None;
        }
        let token = self.peek()?;
        self.position += 1;
        match token {
            Token::N => Some(Plural::N),
            Token::Number(value) => Some(Plural::Number(value)),
            Token::Not => Some(Plural::Not(Box::new(self.unary(depth + 1)?))),
            Token::Open => {
                let inner = self.ternary(depth + 1)?;
                if self.peek() != Some(Token::Close) {
                    return None;
                }
                self.position += 1;
                Some(inner)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
