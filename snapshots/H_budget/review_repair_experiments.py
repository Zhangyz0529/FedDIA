"""Isolated reviewer-repair runs; input deduplication is NOT flow isolation.

Preparation groups normalized model inputs without labels, quarantines label
conflicts, chooses one owner per duplicate group, and re-splits each task/class.
The resulting runs are diagnostic until raw-flow alignment is independently
validated. All workers execute a frozen source snapshot in the output directory.
"""
import argparse
import csv
import hashlib
import json
import os
import pickle
import queue
import random
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent
SEEDS = (42, 43, 123, 2024, 3407)
TAXONOMY = ('BENIGN', 'DDoS', 'DoS', 'FTP-Patator', 'PortScan', 'SSH-Patator')
DATASETS = {
    'CIC_IDS': ('fcl_datasets/cicids_fcl_3clients_3tasks_original_split.pkl', TAXONOMY, 'BENIGN'),
    'USTC': ('fcl_datasets/ustc_fcl_3clients_3tasks.pkl',
             ('Benign', 'Htbot', 'Miuref', 'Neris', 'Virut'), 'Benign'),
    'CIC_DOH': ('fcl_datasets_cicdoh/cicdoh_fcl_3clients_original.pkl',
                ('Benign', 'dns2tcp', 'dnscat2', 'iodine'), 'Benign'),
}
SOURCE_FILES = ('run_federated_cl_v4.py', 'fcl_derpp_reference.py', 'fcl_models_v4.py',
                'fcl_data_utils.py', 'fcl_protocol.py', 'config.py',
                'review_repair_experiments.py')


def save_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, allow_nan=False))
    temporary.replace(path)


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def input_hash(sample):
    from fcl_data_utils import normalize_seq_feature, normalize_stat_feature
    h = hashlib.sha256()
    for array in (normalize_stat_feature(sample['stat_raw']),
                  normalize_seq_feature(sample['seq_feature'])):
        a = np.asarray(array, dtype='<f4')
        h.update(str(a.shape).encode('ascii'))
        h.update(a.tobytes())
    return h.hexdigest()


def members(data):
    for client, tasks in data.items():
        for task, splits in tasks.items():
            for split, samples in splits.items():
                for index, sample in enumerate(samples):
                    yield {'client': client, 'task': task, 'split': split,
                           'index': index, 'label': sample['label']}, sample


def audit(data):
    groups = defaultdict(list)
    for member, sample in members(data):
        groups[input_hash(sample)].append(member)
    duplicates = [{'input_sha256': key, 'members': value}
                  for key, value in sorted(groups.items()) if len(value) > 1]
    return groups, {
        'samples': sum(map(len, groups.values())), 'unique_inputs': len(groups),
        'duplicate_groups': len(duplicates),
        'cross_split_groups': sum(len({m['split'] for m in d['members']}) > 1 for d in duplicates),
        'label_conflict_groups': sum(len({m['label'] for m in d['members']}) > 1 for d in duplicates),
        'duplicates': duplicates,
    }


def prepare(out, dataset='CIC_IDS'):
    out.mkdir(parents=True, exist_ok=True)
    if (out / 'runs').exists():
        raise RuntimeError('Refusing to replace a dataset/source snapshot after runs have started')
    code = out / 'code'
    code.mkdir(exist_ok=True)
    for name in SOURCE_FILES:
        shutil.copy2(ROOT / name, code / name)
    save_json(out / 'code_manifest.json', {name: sha(code / name) for name in SOURCE_FILES})
    relative_source, taxonomy, normal_label = DATASETS[dataset]
    source = ROOT / relative_source
    data = pickle.loads(source.read_bytes())
    groups, report = audit(data)
    save_json(out / 'original_input_audit.json', report)
    inventory = {(m['client'], m['task'], m['split'], m['index']): sample
                 for m, sample in members(data)}
    pools = defaultdict(list)
    rng = random.Random(42)
    assignments = []
    for signature, group in sorted(groups.items()):
        if len({m['label'] for m in group}) != 1:
            continue
        owner = group[rng.randrange(len(group))]
        sample = dict(inventory[(owner['client'], owner['task'], owner['split'], owner['index'])])
        sample['review_input_sha256'] = signature
        pools[(owner['client'], owner['task'], owner['label'])].append(sample)
        assignments.append({'input_sha256': signature, 'owner': owner})
    rebuilt = {client: {task: {'train': [], 'val': [], 'test': []} for task in tasks}
               for client, tasks in data.items()}
    for (client, task, label), samples in sorted(pools.items()):
        rng.shuffle(samples)
        ntrain, nval = int(len(samples) * .7), int(len(samples) * .1)
        if min(ntrain, nval, len(samples) - ntrain - nval) < 1:
            raise ValueError(f'Insufficient class support: {client}/{task}/{label}')
        for split, subset in zip(('train', 'val', 'test'),
                                 (samples[:ntrain], samples[ntrain:ntrain+nval], samples[ntrain+nval:])):
            rebuilt[client][task][split].extend(subset)
    for tasks in rebuilt.values():
        for splits in tasks.values():
            for samples in splits.values():
                rng.shuffle(samples)
    _, after = audit(rebuilt)
    if after['duplicate_groups']:
        raise ValueError('Global input uniqueness verification failed')
    save_json(out / 'repaired_input_audit.json', after)
    save_json(out / 'duplicate_owner_assignments.json', assignments)
    distribution = []
    for version, payload in [('original', data), ('input_unique_resplit', rebuilt)]:
        for client, tasks in payload.items():
            for task, splits in tasks.items():
                for split, samples in splits.items():
                    distribution.append({'version': version, 'client': client, 'task': task,
                                         'split': split, 'support': dict(Counter(s['label'] for s in samples))})
    save_json(out / 'distributions.json', distribution)
    dataset_path = out / ('cicids_input_unique_resplit.pkl' if dataset == 'CIC_IDS'
                          else f'{dataset.lower()}_input_unique_resplit.pkl')
    dataset_path.write_bytes(pickle.dumps(rebuilt, protocol=4))
    save_json(out / 'taxonomy.json', {name: index for index, name in enumerate(taxonomy)})
    save_json(out / 'data_manifest.json', {
        'status': 'READY_DIAGNOSTIC_ONLY', 'source_path': str(source), 'source_sha256': sha(source),
        'data_path': str(dataset_path), 'data_sha256': sha(dataset_path), 'split_seed': 42,
        'samples': after['samples'], 'taxonomy': list(taxonomy),
        'dataset': dataset, 'normal_label': normal_label,
        'duplicate_policy': 'one owner globally; conflicting-label input groups quarantined',
        'split_policy': 'fresh stratified 70/10/20 per owner client/task/class',
        'flow_alignment_validated': False, 'session_disjoint': False, 'time_disjoint': False,
        'limitation': 'Legacy multimodal alignment inherited. Exact-input isolation only; not a final leakage-free dataset.',
    })
    # Independently audit other datasets without assuming their data are clean.
    other_paths = {'USTC': ROOT / 'fcl_datasets/ustc_fcl_3clients_3tasks.pkl',
                   'CIC_DOH': ROOT / 'fcl_datasets_cicdoh/cicdoh_fcl_3clients_original.pkl'}
    for name, path in other_paths.items():
        if path.exists():
            _, other = audit(pickle.loads(path.read_bytes()))
            other.update({'path': str(path), 'sha256': sha(path), 'session_isolation_verified': False})
            save_json(out / f'{name}_input_audit.json', other)
    print(json.dumps({'prepared': str(out), 'before': {k: v for k, v in report.items() if k != 'duplicates'},
                      'after': {k: v for k, v in after.items() if k != 'duplicates'}}), flush=True)


def predictions(v4, model, loader, device):
    import torch
    from sklearn.metrics import f1_score, precision_recall_fscore_support
    targets, probs, losses = [], [], []
    was_training = model.training
    py, npstate = random.getstate(), np.random.get_state()
    with torch.random.fork_rng(devices=[device.index or 0] if device.type == 'cuda' else []):
        try:
            model.eval()
            with torch.no_grad():
                for stat, seq, labels in loader:
                    logits = model(stat.to(device), seq.to(device))
                    losses.append((float(torch.nn.functional.cross_entropy(logits, labels.to(device))), len(labels)))
                    probs.append(logits.softmax(1).cpu().numpy())
                    targets.append(labels.numpy())
        finally:
            random.setstate(py)
            np.random.set_state(npstate)
            model.train(was_training)
    y, p = np.concatenate(targets), np.concatenate(probs)
    pred = p.argmax(1)
    present = np.unique(y)
    precision, recall, f1, support = precision_recall_fscore_support(
        y, pred, labels=np.arange(p.shape[1]), zero_division=0)
    metric = {'acc': float(100 * np.mean(pred == y)),
              'macro_f1': float(100 * f1_score(y, pred, labels=present, average='macro', zero_division=0)),
              'recall': float(100 * recall[present].mean()),
              'precision': float(100 * precision[present].mean()),
              'auc': v4.auc_score(y, p, present)}
    diag = {'loss': sum(loss * n for loss, n in losses) / len(y),
            'prediction_histogram': np.bincount(pred, minlength=p.shape[1]).tolist(),
            'precision': precision.tolist(), 'recall': recall.tolist(),
            'f1': f1.tolist(), 'support': support.tolist()}
    return metric, diag, y, p


def instrument(v4, method, records, round_diags):
    import torch
    base = v4.V4Client
    if method.startswith('DERPP'):
        from fcl_derpp_reference import ReferenceDERPPClient
        base = ReferenceDERPPClient

    class MeasuredClient(base):
        def train(self, model, loader, task_id, logger):
            torch.cuda.synchronize()
            begin = time.monotonic()
            current_samples = 0
            ce_values = []
            joint_values = []
            original_ce = torch.nn.functional.cross_entropy
            original_backward = torch.Tensor.backward

            def measured_ce(*args, **kwargs):
                value = original_ce(*args, **kwargs)
                ce_values.append(float(value.detach()))
                return value

            def measured_backward(value, *args, **kwargs):
                if value.numel() == 1:
                    joint_values.append(float(value.detach()))
                return original_backward(value, *args, **kwargs)

            class CountedLoader:
                def __iter__(inner):
                    nonlocal current_samples
                    for batch in loader:
                        current_samples += len(batch[-1])
                        yield batch

                def __getattr__(inner, name):
                    return getattr(loader, name)

            downlink = len(pickle.dumps({k: x.detach().cpu() for k, x in model.state_dict().items()}))
            torch.nn.functional.cross_entropy = measured_ce
            torch.Tensor.backward = measured_backward
            try:
                state, keys, resources = super().train(model, CountedLoader(), task_id, logger)
            finally:
                torch.nn.functional.cross_entropy = original_ce
                torch.Tensor.backward = original_backward
            torch.cuda.synchronize()
            client_id = getattr(self, 'client_id', getattr(self, 'idx', None))
            round_id = 1 + sum(r['task'] == task_id + 1 and r['client'] == client_id for r in records)
            records.append({'task': task_id + 1, 'client': client_id,
                            'round': round_id, 'call': len(records), **resources, 'current_sample_presentations': current_samples,
                            'train_ce_calls_mean': float(np.mean(ce_values)),
                            'train_joint_loss_mean': float(np.mean(joint_values)),
                            'loss_definition': 'unweighted mean of current/replay CE calls, not joint objective',
                            'seconds': time.monotonic() - begin, 'downlink_full_state_bytes': downlink,
                            'upload_serialized_state_bytes': len(pickle.dumps({k: state[k] for k in keys})),
                            'buffer_samples_at_train_end': len(self.replay_buffer),
                            'buffer_serialized_bytes_at_train_end': len(pickle.dumps(self.replay_buffer))})
            return state, keys, resources

        def store_replay(self, *args, **kwargs):
            super().store_replay(*args, **kwargs)
            if records:
                # Task-end memory update is distinct from the final train call.
                round_diags.append({'event': 'buffer_update', 'samples': len(self.replay_buffer),
                                    'client': self.client_id,
                                    'class_support': dict(Counter(item[2] for item in self.replay_buffer)),
                                    'tensor_storage_bytes': sum(value.nelement() * value.element_size()
                                                                for item in self.replay_buffer for value in item
                                                                if isinstance(value, torch.Tensor)),
                                    'serialized_bytes': len(pickle.dumps(self.replay_buffer))})

    v4.V4Client = MeasuredClient
    original_global_loader = v4.make_global_loader

    def global_loader(data, task_idx, split, *args, **kwargs):
        loader = original_global_loader(data, task_idx, split, *args, **kwargs)
        loader.review_context = {'task': task_idx + 1, 'split': split}
        return loader

    v4.make_global_loader = global_loader

    def evaluate(model, loader, device):
        metrics, diag, _, _ = predictions(v4, model, loader, device)
        round_diags.append({'event': 'evaluation', **getattr(loader, 'review_context', {}),
                            'after_training_task': records[-1]['task'] if records else 0,
                            'after_training_round': records[-1]['round'] if records else 0,
                            **metrics, **diag})
        return metrics

    v4.evaluate = evaluate
    # No-Prior never inspects future training counts. Taxonomy comes from config.
    v4.build_class_counts = lambda data, label_map: [1] * len(label_map)


def save_security(root, yval, pval, ytest, ptest, normal_index):
    from sklearn.metrics import roc_curve
    from scipy.stats import beta
    score_val, score_test = 1 - pval[:, normal_index], 1 - ptest[:, normal_index]
    attack_val, attack_test = yval != normal_index, ytest != normal_index
    fpr, tpr, thresholds = roc_curve(attack_val, score_val, drop_intermediate=False)
    rows = []
    for target in (.01, .001):
        eligible = np.flatnonzero(fpr <= target)
        best_tpr = tpr[eligible].max()
        choices = eligible[tpr[eligible] == best_tpr]
        index = choices[np.argmin(fpr[choices])]
        threshold = float(thresholds[index])
        # An infinite ROC threshold means predict no attack; serialize explicitly.
        row = {'target_fpr': target, 'threshold': threshold if np.isfinite(threshold) else None,
               'threshold_is_positive_infinity': bool(np.isposinf(threshold)),
               'comparison': '>=', 'score': '1 - P(normal)',
               'selection': 'validation only: maximum TPR within FPR cap; then minimum FPR'}
        for name, truth, scores in [('val', attack_val, score_val), ('test', attack_test, score_test)]:
            positive = scores >= threshold
            tp, fp = int(np.sum(positive & truth)), int(np.sum(positive & ~truth))
            tn, fn = int(np.sum(~positive & ~truth)), int(np.sum(~positive & truth))
            row[name] = {'TP': tp, 'FP': fp, 'TN': tn, 'FN': fn,
                         'TPR': tp / (tp + fn), 'FPR': fp / (fp + tn),
                         'benign_fpr_resolution': 1 / (fp + tn)}
            for key, successes, total in [('TPR', tp, tp + fn), ('FPR', fp, fp + tn)]:
                row[name][key + '_binomial_95ci'] = [
                    float(beta.ppf(.025, successes, total - successes + 1)) if successes else 0.,
                    float(beta.ppf(.975, successes + 1, total - successes)) if successes < total else 1.]
            row[name]['ci_limitation'] = 'Pointwise binomial interval; ignores dependence and validation threshold-selection uncertainty.'
        rows.append(row)
    save_json(root / 'low_fpr.json', rows)
    np.savez_compressed(root / 'prediction_scores.npz', y_val=yval, p_val=pval, y_test=ytest, p_test=ptest)


def worker(out, name, seed):
    import optuna
    import torch
    import run_federated_cl_v4 as v4
    from sklearn.metrics import confusion_matrix
    root = out / 'runs' / name / f'seed_{seed}'
    root.mkdir(parents=True, exist_ok=True)
    result_path = root / 'final_result.json'
    manifest = json.loads((out / 'data_manifest.json').read_text())
    code_manifest = json.loads((out / 'code_manifest.json').read_text())
    if sha(manifest['data_path']) != manifest['data_sha256']:
        raise ValueError('Data hash changed')
    if any(sha(ROOT / filename) != value for filename, value in code_manifest.items()):
        raise ValueError('Source snapshot changed')
    if result_path.exists():
        return
    data = pickle.loads(Path(manifest['data_path']).read_bytes())
    label_map = json.loads((out / 'taxonomy.json').read_text())
    expected_taxonomy = DATASETS[manifest.get('dataset', 'CIC_IDS')][1]
    if set(label_map) != set(expected_taxonomy) or sorted(label_map.values()) != list(range(len(label_map))):
        raise ValueError('Invalid taxonomy')
    for m, _ in members(data):
        if m['label'] not in label_map:
            raise ValueError(m)
    if not torch.cuda.is_available():
        raise RuntimeError('CUDA unavailable; refusing CPU fallback')
    torch.set_num_threads(4)
    device = torch.device('cuda:0')
    logger = v4.setup_logger(str(root / 'training.log'))
    records, diags = [], []
    freeze_decisions = []
    instrument(v4, name, records, diags)
    locked_reference = manifest.get('locked_params_reference')
    budget_method = name in {'BudgetNoFreeze', 'BudgetSmall'}
    core = name in {'FedDIA', 'NoFreezeReplay', 'DERPP', 'DERPPNoFreeze', 'BudgetNoFreeze', 'BudgetSmall'} and not locked_reference
    os.environ.update({'V4_FREEZE_BACKBONE': '0' if name in {'NoFreezeReplay', 'LockedNoFreezeReplay', 'NoFreezeNoReplay', 'ReverseNoFreeze', 'DERPPNoFreeze', 'BudgetNoFreeze', 'BudgetSmall'} else '1',
                       'V4_REPLAY_METHOD': 'derpp' if name.startswith('DERPP') else 'er',
                       'V4_COMPONENTS': 'adapter,se,cosface' if name in {'FreezeNoReplay', 'NoFreezeNoReplay'} else 'adapter,se,cosface,replay',
                       'V4_ROUNDS_PER_TASK': '10,5,5' if name == 'Task1Ten' else '5,5,5',
                       'V4_TASK_ORDER': '3,2,1' if name.startswith('Reverse') else '1,2,3',
                       'V4_START_TASK': '1' if name.startswith('Shared') else '0',
                       'V4_FROZEN_TRAINABLE': 'classifier' if name == 'SharedClassifier' else 'adapter_classifier'})

    def make_args(params):
        args = v4.V4Args()
        for key, value in params.items():
            setattr(args, key, value)
        if budget_method:
            args.rounds_schedule = [params[f'rounds_task_{i}'] for i in (1, 2, 3)]
        if name == 'DelayFreeze':
            def freeze_policy(model, dataset, labels, task_id, current_device):
                available = [sample for client in range(args.num_clients)
                             for task in range(task_id + 1)
                             for sample in v4._split(dataset, client, task, 'val')]
                loader = v4.make_loader(available, labels, args.batch_size, True, False)
                metrics, diag, y, _ = predictions(v4, model, loader, current_device)
                normal = labels[manifest.get('normal_label', 'BENIGN')]
                attacks = [int(label) for label in np.unique(y) if label != normal]
                attack_recall = float(np.mean([diag['recall'][label] for label in attacks]))
                already_frozen = bool(freeze_decisions and freeze_decisions[-1]['freeze_after_task'])
                decision = already_frozen or (metrics['macro_f1'] >= 90. and attack_recall >= .85)
                freeze_decisions.append({'task_end': task_id + 1, 'selection_split': 'val',
                                         'available_tasks': list(range(1, task_id + 2)),
                                         'macro_f1_percent': metrics['macro_f1'],
                                         'attack_macro_recall_fraction': attack_recall,
                                         'freeze_after_task': decision,
                                         'rule': 'monotonic freeze when seen-validation Macro-F1 >=90% and attack macro-recall >=85%'})
                return decision
            args.freeze_policy = freeze_policy
        return args

    budget = None
    if budget_method:
        reference = Path(manifest['communication_reference'].format(seed=seed))
        reference_result = json.loads(reference.read_text())
        if reference_result['data_manifest']['data_sha256'] != manifest['data_sha256']:
            raise ValueError('Communication reference has different data')
        budget = int(reference_result['measured_upload_bytes'] + reference_result['measured_downlink_full_state_bytes'])

    def measured_duplex():
        return sum(r['upload_serialized_state_bytes'] + r['downlink_full_state_bytes'] for r in records)

    started = time.monotonic()
    if core:
        study = optuna.create_study(study_name=f'review_repair_{name}_{seed}',
                                   storage=f'sqlite:///{root / "optuna.db"}', direction='maximize',
                                   sampler=optuna.samplers.TPESampler(seed=seed), load_if_exists=True)

        def objective(trial):
            v4.set_seed(seed)
            params = {'lr': trial.suggest_float('lr', 1e-4, 5e-3, log=True),
                      'batch_size': trial.suggest_categorical('batch_size', [32, 64, 128]),
                      'local_epochs': trial.suggest_int('local_epochs', 2, 4)}
            if name.startswith('DERPP'):
                params.update(der_alpha=trial.suggest_float('der_alpha', .05, 2, log=True),
                              der_beta=trial.suggest_float('der_beta', .05, 2, log=True))
            if budget_method:
                params['hidden_dim'] = trial.suggest_categorical('hidden_dim', [64, 96]) if name == 'BudgetSmall' else 128
                estimate_args = v4.V4Args()
                estimate_args.hidden_dim = params['hidden_dim']
                estimate_model = v4.build_model(estimate_args, label_map, [1] * len(label_map),
                                                v4.component_flags(), torch.device('cpu'))
                state = {k: value.detach().clone() for k, value in estimate_model.state_dict().items()}
                # Reserve metadata headroom, then verify actual bytes after training.
                round_bytes_upper = 3 * 2 * (len(pickle.dumps(state)) + 4096)
                total_rounds = min(15, budget // round_bytes_upper)
                if total_rounds < 5:
                    raise RuntimeError('Budget cannot support the predefined three-task schedules')
                params['rounds_task_1'] = trial.suggest_int('rounds_task_1', 3, min(5, total_rounds - 2))
                params['rounds_task_2'] = trial.suggest_int('rounds_task_2', 1, min(5, total_rounds - params['rounds_task_1'] - 1))
                params['rounds_task_3'] = trial.suggest_int('rounds_task_3', 1, min(5, total_rounds - params['rounds_task_1'] - params['rounds_task_2']))
                trial.set_user_attr('communication_cap_bytes', budget)
                trial.set_user_attr('conservative_max_total_rounds', total_rounds)
                v4.set_seed(seed)
            os.environ['V4_RECORD_TASK1_CURVE'] = '0'
            metrics, _ = v4.run_fcl_pipeline(make_args(params), data, label_map, device, logger, 'val')
            if budget_method:
                trial.set_user_attr('actual_duplex_bytes', measured_duplex())
                if measured_duplex() > budget:
                    records.clear()
                    diags.clear()
                    raise optuna.TrialPruned('Actual serialized duplex bytes exceeded cap')
            records.clear()
            diags.clear()
            return metrics['val_macro_f1']

        target = int(os.environ.get('MATCHED_N_TRIALS', '40'))
        while sum(t.state == optuna.trial.TrialState.COMPLETE for t in study.trials) < target:
            study.optimize(objective, n_trials=1, gc_after_trial=True)
        params = study.best_params
        tuning = {'complete_trials': sum(t.state == optuna.trial.TrialState.COMPLETE for t in study.trials),
                  'best_validation_task_average_macro_f1': study.best_value, 'selection_split': 'val'}
    else:
        reference = Path(locked_reference.format(seed=seed)) if locked_reference else out / 'runs/FedDIA' / f'seed_{seed}/best_params.json'
        params = json.loads(reference.read_text())['params']
        tuning = {'locked_reference': str(reference), 'reference_sha256': sha(reference),
                  'selection_split': 'val', 'complete_trials': 0}
    if name.startswith('Shared'):
        checkpoint = out / 'runs/FedDIA' / f'seed_{seed}/task_checkpoints/task_1.pth'
        os.environ['V4_INITIAL_CHECKPOINT'] = str(checkpoint)
        tuning['shared_checkpoint_sha256'] = sha(checkpoint)
        tuning['continuation_rng_policy'] = 'same restarted seed for both branches; not original continuation RNG'
    save_json(root / 'best_params.json', {'params': params, **tuning})
    records.clear()
    diags.clear()
    v4.set_seed(seed)
    torch.cuda.empty_cache()
    torch.cuda.reset_peak_memory_stats()
    os.environ['V4_RECORD_TASK1_CURVE'] = '1'
    os.environ['V4_TASK_CHECKPOINT_ROOT'] = str(root / 'task_checkpoints')
    train_begin = time.monotonic()
    metrics, state = v4.run_fcl_pipeline(make_args(params), data, label_map, device, logger, 'test')
    torch.cuda.synchronize()
    train_seconds = time.monotonic() - train_begin
    peak_bytes = torch.cuda.max_memory_allocated()
    if budget_method and measured_duplex() > budget:
        raise RuntimeError('Final run exceeded measured communication budget')
    torch.save(state, root / 'final_model.pth')
    args = make_args(params)
    model = v4.build_model(args, label_map, [1] * len(label_map), v4.component_flags(), device)
    model.load_state_dict(state)
    pooled = {}
    arrays = {}
    for split in ('val', 'test'):
        samples = [s for c in data.values() for t in c.values() for s in t[split]]
        loader = v4.make_loader(samples, label_map, args.batch_size, True, False)
        torch.cuda.synchronize()
        inference_begin = time.monotonic()
        values, diag, y, p = predictions(v4, model, loader, device)
        torch.cuda.synchronize()
        inference_seconds = time.monotonic() - inference_begin
        pooled[split] = {'metrics': values, 'per_class': diag,
                         'evaluation_seconds_including_transfers_and_metrics': inference_seconds,
                         'evaluation_samples_per_second': len(y) / inference_seconds,
                         'confusion_matrix_counts': confusion_matrix(y, p.argmax(1), labels=range(len(label_map))).tolist()}
        arrays[split] = (y, p)
    save_security(root, *arrays['val'], *arrays['test'], label_map[manifest.get('normal_label', 'BENIGN')])
    save_json(root / 'client_training_records.json', records)
    save_json(root / 'evaluation_diagnostics.json', diags)
    metrics.update({'method': name, 'seed': seed, 'params': params, 'tuning': tuning,
                    'parameter_count': sum(parameter.numel() for parameter in model.parameters()),
                    'data_manifest': manifest, 'code_manifest': code_manifest, 'pooled': pooled,
                    'status': 'COMPLETE_DIAGNOSTIC_ONLY', 'peak_cuda_allocated_bytes': peak_bytes,
                    'training_wall_seconds': train_seconds,
                    'invocation_seconds_including_tuning': time.monotonic() - started,
                    'measured_upload_bytes': sum(r['upload_serialized_state_bytes'] for r in records),
                    'measured_downlink_full_state_bytes': sum(r['downlink_full_state_bytes'] for r in records),
                    'current_sample_presentations': sum(r['current_sample_presentations'] for r in records),
                    'communication_definition': 'pickle serialized simulated full-state downlink and selected-state uplink; not network traffic',
                    'timing_limitation': 'Includes diagnostics, serialization and scalar-loss instrumentation; not an uninstrumented throughput benchmark.',
                    'hardware': {'physical_gpu_slot': os.environ.get('CUDA_VISIBLE_DEVICES'),
                                 'gpu_name': torch.cuda.get_device_name(device),
                                 'gpu_total_memory_bytes': torch.cuda.get_device_properties(device).total_memory,
                                 'torch_version': str(torch.__version__), 'cuda_version': torch.version.cuda},
                    'peak_torch_cuda_reserved_bytes': torch.cuda.max_memory_reserved(),
                    'communication_cap_bytes': budget, 'communication_cap_satisfied': measured_duplex() <= budget if budget is not None else None,
                    'communication_reference': manifest.get('communication_reference'),
                    'freeze_decisions': freeze_decisions,
                    'freeze_policy_definition': 'fixed prespecified 90%/85% seen-validation task-boundary rule' if name == 'DelayFreeze' else None,
                    'task1_diagnostics_test_policy': 'fixed reporting only; never used for tuning or budget selection'})
    save_json(result_path, metrics)
    print(name, seed, metrics['test_macro_f1'], 'COMPLETE_DIAGNOSTIC_ONLY', flush=True)


def run(out):
    import fcntl
    out.mkdir(parents=True, exist_ok=True)
    lock = (out / 'runner.lock').open('a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if not (out / 'data_manifest.json').exists():
        prepare(out)
    jobs = queue.Queue()
    failures = []
    status_lock = threading.Lock()
    status = {}
    snapshot = out / 'code'
    stop = threading.Event()

    def consume(gpu):
        while not stop.is_set():
            try:
                name, seed = jobs.get(timeout=.2)
            except queue.Empty:
                continue
            key = f'{name}/seed_{seed}'
            env = os.environ.copy()
            env.update({'CUDA_VISIBLE_DEVICES': str(gpu), 'SEED': str(seed),
                        'TARGET_DATASET': 'CIC_IDS', 'RUN_MODE': 'Ours', 'V4_VARIANT': 'FULL',
                        'NUM_CLIENTS': '3', 'NUM_TASKS': '3', 'ROUNDS_PER_TASK': '5',
                        'V4_STAGE': 'replay', 'V4_PRIOR_MODE': 'none', 'V4_REPLAY_CAPACITY': '240',
                        'V4_FIXED_UPDATES': '0', 'V4_REPLAY_METHOD': 'er',
                        'FCL_DATA_PATH': str(out / 'cicids_input_unique_resplit.pkl'),
                        'PYTHONUNBUFFERED': '1', 'OMP_NUM_THREADS': '4', 'MKL_NUM_THREADS': '4'})
            # Clear inherited experimental overrides so each run is self-contained.
            for variable in ('V4_INITIAL_CHECKPOINT',):
                env.pop(variable, None)
            log = out / 'runner_logs' / f'{name}_seed_{seed}.log'
            log.parent.mkdir(exist_ok=True)
            with status_lock:
                status[key] = {'status': 'RUNNING', 'gpu': gpu, 'log': str(log)}
                save_json(out / 'progress.json', status)
            with log.open('a') as handle:
                code = subprocess.call([sys.executable, str(snapshot / Path(__file__).name),
                                        'worker', '--output', str(out), '--name', name, '--seed', str(seed)],
                                       cwd=snapshot, env=env, stdout=handle, stderr=subprocess.STDOUT)
            with status_lock:
                status[key]['status'] = 'COMPLETED' if code == 0 else 'FAILED'
                status[key]['exit_code'] = code
                if code:
                    failures.append(key)
                save_json(out / 'progress.json', status)
                summarize(out)
            jobs.task_done()

    stages = [('matched_core', ('FedDIA', 'NoFreezeReplay', 'DERPP')),
              ('task1_budget', ('Task1Ten',)),
              ('locked_2x2', ('LockedNoFreezeReplay', 'FreezeNoReplay', 'NoFreezeNoReplay')),
              ('shared_task1', ('SharedAdapter', 'SharedClassifier')),
              ('reverse_order', ('ReverseFreeze', 'ReverseNoFreeze'))]
    status = {f'{name}/seed_{seed}': {'status': 'QUEUED', 'stage': stage}
              for stage, names in stages for name in names for seed in SEEDS}
    save_json(out / 'progress.json', status)
    save_json(out / 'experiment_plan.json', {'seeds': list(SEEDS), 'trials_per_core_seed': int(os.environ.get('MATCHED_N_TRIALS', '40')),
                                            'stages': stages, 'final_runs': 55,
                                            'limitation': 'Input-unique diagnostic suite only; raw flow/time isolation and partition-seed robustness remain pending.'})
    threads = [threading.Thread(target=consume, args=(gpu,), daemon=True)
               for gpu in os.environ.get('GPU_IDS', '0,1').split(',')]
    for thread in threads:
        thread.start()
    for stage, names in stages:
        print('STAGE', stage, flush=True)
        for name in names:
            for seed in SEEDS:
                jobs.put((name, seed))
        jobs.join()
        if failures:
            print('BLOCKED after failed jobs:', failures, flush=True)
            break
    stop.set()
    for thread in threads:
        thread.join()
    summarize(out)
    if failures:
        raise SystemExit(1)


def smoke(out, method):
    import torch
    import run_federated_cl_v4 as v4
    os.environ.update({'V4_VARIANT': 'FULL', 'V4_STAGE': 'replay',
                       'V4_COMPONENTS': 'adapter,se,cosface,replay', 'V4_PRIOR_MODE': 'none',
                       'V4_ROUNDS_PER_TASK': '1,1,1', 'V4_RECORD_TASK1_CURVE': '1',
                       'V4_FREEZE_BACKBONE': '1', 'V4_REPLAY_METHOD': 'er', 'V4_REPLAY_CAPACITY': '12'})
    original = pickle.loads((out / 'cicids_input_unique_resplit.pkl').read_bytes())
    tiny = {}
    for client, tasks in original.items():
        tiny[client] = {}
        for task, splits in tasks.items():
            tiny[client][task] = {}
            for split, samples in splits.items():
                by_label = defaultdict(list)
                for sample in samples:
                    if len(by_label[sample['label']]) < 3:
                        by_label[sample['label']].append(sample)
                tiny[client][task][split] = [s for group in by_label.values() for s in group]
    label_map = {label: idx for idx, label in enumerate(TAXONOMY)}
    records, diags = [], []
    instrument(v4, method, records, diags)
    args = v4.V4Args()
    args.local_epochs, args.batch_size = 1, 4
    torch.set_num_threads(2)
    logger = v4.setup_logger(str(out / f'smoke_{method}.log'))
    metrics, _ = v4.run_fcl_pipeline(args, tiny, label_map, torch.device('cuda:0'), logger, 'test')
    assert len(records) == 9
    assert all(r['optimizer_updates'] == 2 and r['current_sample_presentations'] == 6 for r in records)
    assert all(np.isfinite(r['train_joint_loss_mean']) for r in records)
    assert all(d['split'] in {'val', 'test'} for d in diags if d['event'] == 'evaluation')
    save_json(out / f'smoke_{method}.json', {'status': 'PASSED', 'records': records, 'metrics': metrics})
    print('SMOKE PASSED', method, flush=True)


def summarize(out):
    rows = []
    for path in sorted((out / 'runs').glob('*/seed_*/final_result.json')):
        result = json.loads(path.read_text())
        rows.append({'method': result['method'], 'seed': result['seed'],
                     'task_average_macro_f1': result['test_macro_f1'],
                     'pooled_macro_f1': result['pooled']['test']['metrics']['macro_f1'],
                     'bwt_pp': result['test_f1_bwt'], 'training_seconds': result['training_wall_seconds'],
                     'upload_bytes': result['measured_upload_bytes'],
                     'downlink_bytes': result['measured_downlink_full_state_bytes']})
    if rows:
        with (out / 'seed_results.csv').open('w', newline='') as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        grouped = defaultdict(list)
        for row in rows:
            grouped[row['method']].append(row)
        summary = []
        for method, runs in grouped.items():
            item = {'method': method, 'completed_seeds': len(runs)}
            for column in list(rows[0])[2:]:
                values = [r[column] for r in runs]
                item[column + '_mean'] = float(np.mean(values))
                item[column + '_std'] = float(np.std(values, ddof=1)) if len(values) > 1 else 0.
            summary.append(item)
        save_json(out / 'summary.json', summary)
    plan = out / 'experiment_plan.json'
    total = json.loads(plan.read_text()).get('final_runs', 55) if plan.exists() else 55
    print('completed final runs:', len(rows), '/', total, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('prepare', 'worker', 'run', 'status', 'smoke', 'launch'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--name')
    parser.add_argument('--seed', type=int)
    parser.add_argument('--dataset', choices=tuple(DATASETS), default='CIC_IDS')
    args = parser.parse_args()
    out = args.output.resolve()
    if args.action == 'prepare':
        prepare(out, args.dataset)
    elif args.action == 'worker':
        worker(out, args.name, args.seed)
    elif args.action == 'run':
        run(out)
    elif args.action == 'smoke':
        smoke(out, args.name)
    elif args.action == 'launch':
        out.mkdir(parents=True, exist_ok=True)
        with (out / 'launcher.log').open('a') as handle:
            process = subprocess.Popen([sys.executable, str(Path(__file__).resolve()),
                                        'run', '--output', str(out)], cwd=ROOT,
                                       stdin=subprocess.DEVNULL, stdout=handle,
                                       stderr=subprocess.STDOUT, start_new_session=True)
        save_json(out / 'launcher.json', {'pid': process.pid, 'started': time.strftime('%Y-%m-%d %H:%M:%S'),
                                         'output': str(out), 'log': str(out / 'launcher.log')})
        print('BACKGROUND PID', process.pid, flush=True)
    else:
        summarize(out)


if __name__ == '__main__':
    main()
