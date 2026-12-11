use pretty_assertions::assert_eq;
use sigmaos_kill::signal_number;

#[test]
fn names_and_numbers() {
    assert_eq!(signal_number("TERM"), Some(15));
    assert_eq!(signal_number("SIGKILL"), Some(9));
    assert_eq!(signal_number("9"), Some(9));
    assert_eq!(signal_number("HUP"), Some(1));
    assert_eq!(signal_number("bogus"), None);
}
