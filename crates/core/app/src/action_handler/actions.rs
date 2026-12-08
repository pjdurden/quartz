use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use cnidarium::{StateRead, StateWrite};
use penumbra_sdk_transaction::Action;
use penumbra_sdk_txhash::TransactionContext;

use super::AppActionHandler;
use cnidarium_component::ActionHandler as _;

#[async_trait]
impl AppActionHandler for Action {
    type CheckStatelessContext = TransactionContext;

    async fn check_stateless(&self, context: TransactionContext) -> Result<()> {
        match self {
            Action::Spend(action) => action.check_stateless(context).await,
            Action::Delegate(action) => action.check_stateless(()).await,
            Action::Undelegate(action) => action.check_stateless(()).await,
            Action::UndelegateClaim(action) => action.check_stateless(()).await,
            Action::ValidatorDefinition(action) => action.check_stateless(()).await,
            Action::Output(action) => action.check_stateless(()).await,
        }
    }

    async fn check_historical<S: StateRead + 'static>(&self, state: Arc<S>) -> Result<()> {
        match self {
            Action::Delegate(action) => action.check_historical(state).await,
            Action::Undelegate(action) => action.check_historical(state).await,
            Action::UndelegateClaim(action) => action.check_historical(state).await,
            Action::ValidatorDefinition(action) => action.check_historical(state).await,
            Action::Spend(action) => action.check_historical(state).await,
            Action::Output(action) => action.check_historical(state).await,
        }
    }

    async fn check_and_execute<S: StateWrite>(&self, state: S) -> Result<()> {
        match self {
            Action::Delegate(action) => action.check_and_execute(state).await,
            Action::Undelegate(action) => action.check_and_execute(state).await,
            Action::UndelegateClaim(action) => action.check_and_execute(state).await,
            Action::ValidatorDefinition(action) => action.check_and_execute(state).await,
            Action::Spend(action) => action.check_and_execute(state).await,
            Action::Output(action) => action.check_and_execute(state).await,
        }
    }
}
