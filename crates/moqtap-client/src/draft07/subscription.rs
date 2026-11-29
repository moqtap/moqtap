/// Subscription lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionState {
    /// Initial state before any SUBSCRIBE message is sent.
    Idle,
    /// SUBSCRIBE has been sent; awaiting OK or ERROR.
    Subscribing,
    /// Subscription is accepted and data may be flowing.
    Active,
    /// Subscription has ended (error, unsubscribe, or subscribe done).
    Done,
}

/// Errors that can occur during subscription state transitions.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SubscriptionError {
    /// An event was received that is not valid for the current state.
    #[error("invalid transition from {from:?} on event {event}")]
    InvalidTransition {
        /// The state the machine was in when the invalid event arrived.
        from: SubscriptionState,
        /// The name of the event that was rejected.
        event: String,
    },
}

/// What the subscribing peer may still send after this endpoint ended a
/// subscription it publishes: messages written before the peer read the one
/// that ended it.
///
/// Either end can end a subscription: the subscriber with UNSUBSCRIBE
/// (draft-07 Section 6.6) and the publisher with SUBSCRIBE_DONE (draft-07
/// Section 6.19). Each can be written before the other one arrives, so an
/// UNSUBSCRIBE or SUBSCRIBE_UPDATE already on its way when this endpoint
/// ended the subscription is ordinary traffic.
///
/// One UNSUBSCRIBE closes the window, because the subscriber sends nothing
/// after it. After SUBSCRIBE_ERROR only an update can be in flight: an update is
/// taken before the answer, and an UNSUBSCRIBE only from Active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Late {
    /// Nothing: the subscription is live, has not started, or the peer ended it.
    Nothing,
    /// An update, after this endpoint answered with SUBSCRIBE_ERROR.
    Update,
    /// An update or one UNSUBSCRIBE, after this endpoint's SUBSCRIBE_DONE.
    UpdateOrUnsubscribe,
}

/// Pure state machine for a MoQT subscription (draft-07).
/// Transitions: Idle → Subscribing → Active → Done.
pub struct SubscriptionStateMachine {
    state: SubscriptionState,
    late: Late,
}

impl Default for SubscriptionStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl SubscriptionStateMachine {
    /// Creates a new state machine in the [`SubscriptionState::Idle`] state.
    pub fn new() -> Self {
        Self { state: SubscriptionState::Idle, late: Late::Nothing }
    }

    /// Returns the current state of the subscription.
    pub fn state(&self) -> SubscriptionState {
        self.state
    }

    /// Idle → Subscribing (SUBSCRIBE sent).
    pub fn on_subscribe_sent(&mut self) -> Result<(), SubscriptionError> {
        if self.state == SubscriptionState::Idle {
            self.state = SubscriptionState::Subscribing;
            Ok(())
        } else {
            Err(SubscriptionError::InvalidTransition {
                from: self.state,
                event: "on_subscribe_sent".to_string(),
            })
        }
    }

    /// Subscribing → Active (SUBSCRIBE_OK received).
    pub fn on_subscribe_ok(&mut self) -> Result<(), SubscriptionError> {
        if self.state == SubscriptionState::Subscribing {
            self.state = SubscriptionState::Active;
            Ok(())
        } else {
            Err(SubscriptionError::InvalidTransition {
                from: self.state,
                event: "on_subscribe_ok".to_string(),
            })
        }
    }

    /// Subscribing → Done (SUBSCRIBE_ERROR received).
    pub fn on_subscribe_error(&mut self) -> Result<(), SubscriptionError> {
        if self.state == SubscriptionState::Subscribing {
            self.state = SubscriptionState::Done;
            Ok(())
        } else {
            Err(SubscriptionError::InvalidTransition {
                from: self.state,
                event: "on_subscribe_error".to_string(),
            })
        }
    }

    /// Active → Done (UNSUBSCRIBE sent).
    pub fn on_unsubscribe(&mut self) -> Result<(), SubscriptionError> {
        if self.state == SubscriptionState::Active {
            self.state = SubscriptionState::Done;
            Ok(())
        } else {
            Err(SubscriptionError::InvalidTransition {
                from: self.state,
                event: "on_unsubscribe".to_string(),
            })
        }
    }

    /// SUBSCRIBE_UPDATE received -- a self-transition, from Subscribing as well as
    /// from Active.
    ///
    /// Section 6.5 orders an update against the subscription rather than
    /// against the subscription's answer. All it asks of the identifier is
    /// that it already name something: "This MUST match an existing Subscribe
    /// ID" — and a Subscribe ID exists from the moment the SUBSCRIBE carrying
    /// it is sent, not from the moment it is answered.
    ///
    /// So a peer that sends SUBSCRIBE and SUBSCRIBE_UPDATE back to back breaks no
    /// rule this draft states, and an update arriving before the answer leaves
    /// the subscription where it found it. `Idle` and `Done` are still refused:
    /// in neither does the subscription an update names exist.
    pub fn on_subscribe_update(&mut self) -> Result<(), SubscriptionError> {
        if matches!(self.state, SubscriptionState::Subscribing | SubscriptionState::Active) {
            Ok(())
        } else {
            Err(SubscriptionError::InvalidTransition {
                from: self.state,
                event: "on_subscribe_update".to_string(),
            })
        }
    }

    /// Active → Done (SUBSCRIBE_DONE received — publisher finished, and `Done` unchanged).
    ///
    /// # Why `Done` is not refused
    ///
    /// Because UNSUBSCRIBE is usually what put the subscription there, and this
    /// message is what a publisher is meant to answer one with. A subscriber
    /// that withdraws is told the subscription has ended, with a code saying it
    /// was its own doing — so `on_unsubscribe` followed by `on_subscribe_done` is
    /// the ordinary end of a subscription rather than a peer misbehaving.
    ///
    /// Refusing the second half would make a conforming relay's last message
    /// read as a protocol error against this endpoint's own bookkeeping — an
    /// `invalid transition from Done` raised against this endpoint, not the
    /// relay, and so a wall rather than a finding about the peer.
    ///
    /// `Idle` and `Subscribing` are still refused. In neither is there an active
    /// subscription for this message to end.
    pub fn on_subscribe_done(&mut self) -> Result<(), SubscriptionError> {
        match self.state {
            SubscriptionState::Active => {
                self.state = SubscriptionState::Done;
                Ok(())
            }
            SubscriptionState::Done => Ok(()),
            _ => Err(SubscriptionError::InvalidTransition {
                from: self.state,
                event: "on_subscribe_done".to_string(),
            }),
        }
    }
}

/// The same six transitions, named for the end that sees them.
///
/// A subscription this endpoint publishes runs through the states in the same
/// order as one it subscribes to, with every message going the other way: the
/// SUBSCRIBE arrives instead of leaving, the answer leaves instead of
/// arriving. Sharing the transitions and not the names is what lets a refusal
/// say which event was refused, rather than naming the mirror image of it.
impl SubscriptionStateMachine {
    /// Idle -> Subscribing (SUBSCRIBE received from a subscribing peer).
    pub fn on_subscribe_received(&mut self) -> Result<(), SubscriptionError> {
        self.on_subscribe_sent().map_err(|_| SubscriptionError::InvalidTransition {
            from: self.state(),
            event: "on_subscribe_received".to_string(),
        })
    }

    /// Subscribing -> Active (SUBSCRIBE_OK sent to the subscribing peer).
    pub fn on_subscribe_ok_sent(&mut self) -> Result<(), SubscriptionError> {
        self.on_subscribe_ok().map_err(|_| SubscriptionError::InvalidTransition {
            from: self.state(),
            event: "on_subscribe_ok_sent".to_string(),
        })
    }

    /// Subscribing -> Done (SUBSCRIBE_ERROR sent to the subscribing peer).
    pub fn on_subscribe_error_sent(&mut self) -> Result<(), SubscriptionError> {
        self.on_subscribe_error().map_err(|_| SubscriptionError::InvalidTransition {
            from: self.state(),
            event: "on_subscribe_error_sent".to_string(),
        })?;
        self.late = Late::Update;
        Ok(())
    }

    /// Active -> Done (UNSUBSCRIBE received from the subscribing peer), and
    /// `Done` unchanged for the one UNSUBSCRIBE that may cross this endpoint's
    /// SUBSCRIBE_DONE. See `Late`.
    pub fn on_unsubscribe_received(&mut self) -> Result<(), SubscriptionError> {
        if self.state == SubscriptionState::Done && self.late == Late::UpdateOrUnsubscribe {
            self.late = Late::Nothing;
            return Ok(());
        }
        self.on_unsubscribe().map_err(|_| SubscriptionError::InvalidTransition {
            from: self.state(),
            event: "on_unsubscribe_received".to_string(),
        })
    }

    /// Active -> Done (SUBSCRIBE_DONE sent to the subscribing peer), and `Done`
    /// unchanged — this endpoint answers a peer's UNSUBSCRIBE with this
    /// message, and the withdrawal it answers has already recorded the end.
    /// See [`SubscriptionStateMachine::on_subscribe_done`], whose tolerance this inherits.
    pub fn on_subscribe_done_sent(&mut self) -> Result<(), SubscriptionError> {
        let ended_here = self.state == SubscriptionState::Active;
        self.on_subscribe_done().map_err(|_| SubscriptionError::InvalidTransition {
            from: self.state(),
            event: "on_subscribe_done_sent".to_string(),
        })?;
        if ended_here {
            self.late = Late::UpdateOrUnsubscribe;
        }
        Ok(())
    }

    /// Subscribing or Active, unchanged (SUBSCRIBE_UPDATE received from the subscribing
    /// peer), and `Done` unchanged while an update may still cross the message
    /// this endpoint ended the subscription with. See `Late`.
    pub fn on_subscribe_update_received(&mut self) -> Result<(), SubscriptionError> {
        if self.state == SubscriptionState::Done && self.late != Late::Nothing {
            return Ok(());
        }
        self.on_subscribe_update().map_err(|_| SubscriptionError::InvalidTransition {
            from: self.state(),
            event: "on_subscribe_update_received".to_string(),
        })
    }
}
